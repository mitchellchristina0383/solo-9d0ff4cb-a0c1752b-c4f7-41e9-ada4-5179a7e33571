"""End-to-end acceptance tests for the DHCP relay lab.

Runs the real engine over loopback UDP (no mocks) plus HTTP API checks if a
server is provided.  Stdlib only; run with:

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dhcplab import dhcp  # noqa: E402
from dhcplab.engine import Engine  # noqa: E402
from dhcplab.server import load_config  # noqa: E402

CONFIG = ROOT / "config" / "lab.json"


class CodecTests(unittest.TestCase):
    def test_discover_offer_round_trip(self):
        mac = bytes.fromhex("020000000001")
        discover = dhcp.encode_discover(
            xid=0xCAFE, chaddr=mac, client_id=b"cid", requested_ip="10.0.1.10", giaddr="10.0.1.1"
        )
        msg = dhcp.decode_packet(discover)
        self.assertEqual(msg.op, dhcp.BOOTREQUEST)
        self.assertEqual(msg.message_type, dhcp.DHCPDISCOVER)
        self.assertEqual(msg.giaddr, "10.0.1.1")
        self.assertEqual(msg.xid, 0xCAFE)
        self.assertEqual(msg.option_ip(dhcp.OPT_REQUESTED_IP), "10.0.1.10")

        grant = dhcp.LeaseGrant(
            yiaddr="10.0.1.10",
            subnet_mask="255.255.255.0",
            routers=["10.0.1.254"],
            dns=["10.0.1.2"],
            lease_time=600,
            renewal_time=300,
            server_id="10.0.10.10",
        )
        offer = dhcp.encode_offer(xid=0xCAFE, chaddr=mac, client_id=b"cid", grant=grant, giaddr="10.0.1.1")
        reply = dhcp.decode_packet(offer)
        self.assertEqual(reply.op, dhcp.BOOTREPLY)
        self.assertEqual(reply.message_type, dhcp.DHCPOFFER)
        self.assertEqual(reply.yiaddr, "10.0.1.10")
        self.assertEqual(reply.giaddr, "10.0.1.1")
        self.assertEqual(reply.option_ip(dhcp.OPT_SERVER_IDENTIFIER), "10.0.10.10")
        self.assertEqual(reply.client_identifier, b"cid")

    def test_rejects_bad_packets(self):
        with self.assertRaises(dhcp.DHCPCodecError):
            dhcp.decode_packet(b"\x01" * 20)
        # Valid BOOTP header but a corrupt magic cookie (not DHCP, not legacy BOOTP).
        header = b"\x01\x01\x06\x00" + b"\x00" * 232
        with self.assertRaises(dhcp.DHCPCodecError):
            dhcp.decode_packet(header + b"\xde\xad\xbe\xef")


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = Engine(load_config(str(CONFIG)))
        self.engine.start()

    def tearDown(self):
        self.engine.stop()

    def wait_settled(self, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not self.engine.pending:
                return
            time.sleep(0.05)
        self.fail("transactions did not settle in time")

    def test_same_xid_both_networks_replies_return_to_origin(self):
        result = self.engine.submit_request(
            {"xid": "0xCAFE", "client_id": "shared-cid", "networks": "both"}
        )
        self.assertEqual(result["xid"], 0xCAFE)
        self.assertEqual(len(result["txns"]), 2)
        self.wait_settled()
        snap = self.engine.snapshot()
        by_net = {t["network"]: t for t in snap["transactions"]}
        self.assertEqual(by_net["LAN1"]["state"], "offered")
        self.assertEqual(by_net["LAN2"]["state"], "offered")
        # Same transaction identity on both networks.
        self.assertEqual(by_net["LAN1"]["xid"], by_net["LAN2"]["xid"])
        self.assertEqual(by_net["LAN1"]["client_id"], by_net["LAN2"]["client_id"])
        # Each answer came from that network's upstream and fits its subnet.
        # LAN1's new overlapping pool has A allocating 10.0.1.11 first (the
        # single address shared with B's LAN1 pool).
        self.assertEqual(by_net["LAN1"]["offer"]["yiaddr"], "10.0.1.11")
        self.assertEqual(by_net["LAN1"]["offer"]["server_id"], "10.0.10.10")
        self.assertEqual(by_net["LAN2"]["offer"]["yiaddr"], "10.0.2.30")
        self.assertEqual(by_net["LAN2"]["offer"]["server_id"], "10.0.20.20")
        self.assertTrue(by_net["LAN1"]["offer"]["subnet_ok"])
        self.assertTrue(by_net["LAN2"]["offer"]["subnet_ok"])
        # The LAN1 book reports the A/B pool intersection and the offered lease.
        book = next(b for b in snap["address_books"] if b["id"] == "LAN1")
        self.assertEqual(book["intersection"], ["10.0.1.11"])
        self.assertEqual({l["ip"] for l in book["leases"]}, {"10.0.1.11"})

    def test_switch_applies_only_to_new_requests(self):
        # Make A slow so the first request is reliably in flight during the switch.
        self.engine.set_delay({"upstream": "A", "delay_ms": 1200})
        self.engine.submit_request(
            {"xid": "111", "client_id": "old", "networks": ["LAN1"], "timeout_ms": 5000}
        )
        time.sleep(0.15)
        switched = self.engine.switch_route({"network": "LAN1", "upstream": "B"})
        self.assertTrue(switched["changed"])
        self.engine.submit_request({"xid": "222", "client_id": "new", "networks": ["LAN1"]})
        time.sleep(1.6)
        snap = self.engine.snapshot()
        txns = {t["client_id"]: t for t in snap["transactions"]}
        # Already forwarded request is still served by the old upstream.
        self.assertEqual(txns["old"]["sent_to"]["upstream_id"], "A")
        self.assertEqual(txns["old"]["offer"]["server_id"], "10.0.10.10")
        self.assertTrue(txns["old"]["sent_to"]["pinned"])
        # New request went to the new upstream immediately.
        self.assertEqual(txns["new"]["sent_to"]["upstream_id"], "B")
        self.assertEqual(txns["new"]["offer"]["server_id"], "10.0.20.20")
        self.assertEqual(txns["new"]["route_now"]["upstream_id"], "B")

    def test_timeout_before_offer_releases_provisional_hold(self):
        # A is very slow and the client times out well before the OFFER timer.
        self.engine.set_delay({"upstream": "A", "delay_ms": 1200})
        result = self.engine.submit_request(
            {"xid": "333", "client_id": "late", "networks": ["LAN1"], "timeout_ms": 350}
        )
        txn_id = result["txns"][0]
        time.sleep(0.8)
        snap = self.engine.snapshot()
        txn = next(t for t in snap["transactions"] if t["id"] == txn_id)
        self.assertEqual(txn["state"], "timeout")
        # The address provisionally held at DISCOVER receipt is given back.
        self.assertEqual(txn["reserved_ip"], "10.0.1.11")
        self.assertEqual(txn["released_ip"], "10.0.1.11")
        book = next(b for b in snap["address_books"] if b["id"] == "LAN1")
        self.assertEqual(book["leases"], [])
        self.assertGreaterEqual(book["stats"]["released"], 1)
        release_events = [e for e in snap["events"] if e["kind"] == "addr_release"]
        self.assertTrue(release_events, "no addr_release event recorded")
        # Let the (now canceled) server send window pass: no OFFER is emitted.
        time.sleep(1.0)
        snap = self.engine.snapshot()
        txn = next(t for t in snap["transactions"] if t["id"] == txn_id)
        self.assertEqual(txn["state"], "timeout")
        self.assertIsNone(txn["offer"])
        self.assertEqual(txn["late_discards"], 0)
        net = next(n for n in snap["networks"] if n["id"] == "LAN1")
        self.assertEqual(net["stats"]["timed_out"], 1)
        self.assertEqual(net["stats"]["late_dropped"], 0)
        server_a = next(u for u in snap["upstreams"] if u["id"] == "A")
        self.assertEqual(server_a["stats"]["offered"], 0)

    def test_late_offer_after_timeout_is_still_dropped(self):
        # Even with the new cancel-on-timeout behavior, an OFFER that somehow
        # reaches the relay after timeout must still hit the drop path.
        self.engine.set_delay({"upstream": "A", "delay_ms": 2000})
        result = self.engine.submit_request(
            {"xid": "334", "client_id": "late-inject", "networks": ["LAN1"], "timeout_ms": 300}
        )
        txn_id = result["txns"][0]
        time.sleep(0.6)
        txn = self.engine.txns[txn_id]
        self.assertEqual(txn["state"], "timeout")
        net = self.engine.networks["LAN1"]
        offer = dhcp.encode_offer(
            xid=txn["xid"],
            chaddr=txn["chaddr"],
            client_id=txn["cid_bytes"],
            grant=dhcp.LeaseGrant(
                yiaddr="10.0.1.11",
                subnet_mask="255.255.255.0",
                routers=["10.0.1.254"],
                dns=[],
                lease_time=600,
                renewal_time=300,
                server_id="10.0.10.10",
            ),
            giaddr="10.0.1.1",
        )
        net.relay_transport._sock.sendto(offer, ("127.0.0.1", net.relay_port))  # type: ignore[attr-defined]
        time.sleep(0.4)
        snap = self.engine.snapshot()
        txn_out = next(t for t in snap["transactions"] if t["id"] == txn_id)
        self.assertEqual(txn_out["state"], "timeout")
        self.assertEqual(txn_out["late_discards"], 1)
        net_out = next(n for n in snap["networks"] if n["id"] == "LAN1")
        self.assertEqual(net_out["stats"]["late_dropped"], 1)
        late_events = [e for e in snap["events"] if e["kind"] == "late_drop"]
        self.assertTrue(late_events, "no late_drop event recorded")

    def test_late_offer_after_completion_is_dropped(self):
        # Duplicate OFFER: first completes the transaction, second is late.
        result = self.engine.submit_request(
            {"xid": "444", "client_id": "dup", "networks": ["LAN1"]}
        )
        self.wait_settled()
        txn_id = result["txns"][0]
        txn = self.engine.txns[txn_id]
        # Replay the very same OFFER packet the relay already forwarded.
        net = self.engine.networks["LAN1"]
        offer = dhcp.encode_offer(
            xid=txn["xid"],
            chaddr=txn["chaddr"],
            client_id=txn["cid_bytes"],
            grant=dhcp.LeaseGrant(
                yiaddr="10.0.1.99",
                subnet_mask="255.255.255.0",
                routers=["10.0.1.254"],
                dns=[],
                lease_time=600,
                renewal_time=300,
                server_id="10.0.10.10",
            ),
            giaddr="10.0.1.1",
        )
        # Feed it to the relay as if the server sent it again.
        from dhcplab import dhcp as d

        net.relay_transport._sock.sendto(offer, ("127.0.0.1", net.relay_port))  # type: ignore[attr-defined]
        time.sleep(0.4)
        snap = self.engine.snapshot()
        txn_out = next(t for t in snap["transactions"] if t["id"] == txn_id)
        self.assertEqual(txn_out["state"], "offered")
        self.assertEqual(txn_out["late_discards"], 1)
        net_out = next(n for n in snap["networks"] if n["id"] == "LAN1")
        self.assertEqual(net_out["stats"]["late_dropped"], 1)

    def test_delay_affects_latency(self):
        self.engine.set_delay({"upstream": "A", "delay_ms": 800})
        self.engine.submit_request({"xid": "555", "client_id": "slow", "networks": ["LAN1"]})
        self.wait_settled()
        txn = self.engine.snapshot()["transactions"][0]
        self.assertEqual(txn["state"], "offered")
        self.assertGreaterEqual(txn["latency_ms"], 780)
        self.assertLess(txn["latency_ms"], 1200)

    def test_duplicate_in_flight_rejected(self):
        self.engine.set_delay({"upstream": "A", "delay_ms": 2000})
        self.engine.submit_request(
            {"xid": "666", "client_id": "x", "networks": ["LAN1"], "timeout_ms": 3000}
        )
        with self.assertRaises(ValueError):
            self.engine.submit_request(
                {"xid": "666", "client_id": "x", "networks": ["LAN1"]}
            )

    # ------------------------------------------------- overlapping pools
    def _txn(self, snap, client_id):
        return next(t for t in snap["transactions"] if t["client_id"] == client_id)

    def _book(self, snap, net_id="LAN1"):
        return next(b for b in snap["address_books"] if b["id"] == net_id)

    def test_contention_for_last_address_marks_winner_and_pool_full(self):
        self.engine.reset()
        self.engine.set_delay({"upstream": "A", "delay_ms": 250})
        # Seed client occupies the shared intersection address 10.0.1.11 via A.
        self.engine.submit_request(
            {"client_id": "seed", "mac": "02:00:00:00:00:0a", "networks": ["LAN1"]}
        )
        self.wait_settled()
        snap = self.engine.snapshot()
        seed = self._txn(snap, "seed")
        self.assertEqual(seed["state"], "offered")
        self.assertEqual(seed["offer"]["yiaddr"], "10.0.1.11")

        # A's LAN1 pool now has exactly one free address: 10.0.1.12.
        self.engine.set_delay({"upstream": "A", "delay_ms": 1500})
        self.engine.submit_request(
            {
                "client_id": "jia",
                "mac": "02:00:00:00:00:02",
                "networks": ["LAN1"],
                "timeout_ms": 5000,
            }
        )
        self.engine.submit_request(
            {
                "client_id": "yi",
                "mac": "02:00:00:00:00:03",
                "networks": ["LAN1"],
                "timeout_ms": 5000,
            }
        )
        time.sleep(0.6)  # both DISCOVERs have reached A and been reserved
        mid = self.engine.snapshot()
        jia_mid = self._txn(mid, "jia")
        yi_mid = self._txn(mid, "yi")
        # First arrival holds the last address; the second is rejected at once.
        self.assertEqual(jia_mid["alloc"]["ip"], "10.0.1.12")
        self.assertEqual(jia_mid["alloc"]["phase"], "hold")
        self.assertEqual(yi_mid["state"], "no_address")
        self.assertIn("池", yi_mid["fail_reason"])

        time.sleep(1.6)  # let jia's delayed OFFER out
        snap = self.engine.snapshot()
        jia = self._txn(snap, "jia")
        yi = self._txn(snap, "yi")
        self.assertEqual(jia["state"], "offered")
        self.assertEqual(jia["offer"]["yiaddr"], "10.0.1.12")
        self.assertEqual(jia["offer"]["upstream_id"], "A")
        self.assertEqual(jia["alloc"]["phase"], "offered")
        self.assertEqual(yi["state"], "no_address")
        self.assertIsNone(yi["offer"])

        book = self._book(snap)
        owners = {l["ip"]: l["client_id"] for l in book["leases"]}
        self.assertEqual(owners, {"10.0.1.11": "seed", "10.0.1.12": "jia"})
        self.assertEqual(book["stats"]["pool_full"], 1)
        net = next(n for n in snap["networks"] if n["id"] == "LAN1")
        self.assertEqual(net["stats"]["no_address"], 1)
        full_events = [e for e in snap["events"] if e["kind"] in ("server_pool_full", "txn_no_address")]
        self.assertGreaterEqual(len(full_events), 2)

    def test_cross_upstream_reuse_of_shared_address(self):
        self.engine.reset()
        self.engine.set_delay({"upstream": "A", "delay_ms": 150})
        self.engine.set_delay({"upstream": "B", "delay_ms": 150})

        # Client roam is served by A first and lands on the intersection .11.
        self.engine.submit_request(
            {"client_id": "roam", "mac": "02:00:00:00:00:10", "networks": ["LAN1"]}
        )
        self.wait_settled()
        snap = self.engine.snapshot()
        roam_a = self._txn(snap, "roam")
        self.assertEqual(roam_a["offer"]["yiaddr"], "10.0.1.11")
        self.assertEqual(roam_a["offer"]["upstream_id"], "A")

        # Switch LAN1 to B; the same client asks again.
        self.assertTrue(self.engine.switch_route({"network": "LAN1", "upstream": "B"})["changed"])
        self.engine.submit_request(
            {"client_id": "roam", "mac": "02:00:00:00:00:10", "networks": ["LAN1"]}
        )
        self.wait_settled()
        snap = self.engine.snapshot()
        roam_txns = [t for t in snap["transactions"] if t["client_id"] == "roam"]
        roam_b = roam_txns[0]  # snapshot is newest-first
        self.assertEqual(roam_b["state"], "offered")
        self.assertEqual(roam_b["offer"]["yiaddr"], "10.0.1.11")
        self.assertEqual(roam_b["offer"]["upstream_id"], "B")
        self.assertTrue(roam_b["alloc"]["reused"])
        self.assertEqual(roam_b["alloc"]["source"], "client-affinity")

        # A different client via B must not receive the occupied shared .11.
        self.engine.submit_request(
            {"client_id": "intruder", "mac": "02:00:00:00:00:11", "networks": ["LAN1"]}
        )
        self.wait_settled()
        snap = self.engine.snapshot()
        other = self._txn(snap, "intruder")
        self.assertEqual(other["offer"]["yiaddr"], "10.0.1.10")
        self.assertEqual(other["offer"]["upstream_id"], "B")

        book = self._book(snap)
        owners = {l["ip"]: l["client_id"] for l in book["leases"]}
        self.assertEqual(owners["10.0.1.11"], "roam")
        self.assertEqual(owners["10.0.1.10"], "intruder")
        # Every offered address is retained until reset.
        self.assertEqual({l["phase"] for l in book["leases"]}, {"offered"})

        # Reset wipes the shared record and restores the initial route A.
        self.engine.reset()
        snap = self.engine.snapshot()
        self.assertEqual(self._book(snap)["leases"], [])
        lan1 = next(n for n in snap["networks"] if n["id"] == "LAN1")
        self.assertEqual(lan1["upstream_id"], "A")

    def test_timeout_releases_hold_and_address_is_reallocatable(self):
        self.engine.reset()
        self.engine.set_delay({"upstream": "A", "delay_ms": 1200})
        self.engine.submit_request(
            {
                "client_id": "victim",
                "mac": "02:00:00:00:00:20",
                "networks": ["LAN1"],
                "timeout_ms": 350,
            }
        )
        time.sleep(0.8)
        snap = self.engine.snapshot()
        victim = self._txn(snap, "victim")
        self.assertEqual(victim["state"], "timeout")
        self.assertEqual(victim["released_ip"], "10.0.1.11")
        self.assertEqual(self._book(snap)["leases"], [])

        # After the release the address can be requested explicitly (option 50)
        # and granted by the same slow-ish upstream once its delay is lowered.
        self.engine.set_delay({"upstream": "A", "delay_ms": 200})
        self.engine.submit_request(
            {
                "client_id": "reborn",
                "mac": "02:00:00:00:00:21",
                "networks": ["LAN1"],
                "requested_ip": "10.0.1.11",
                "timeout_ms": 2000,
            }
        )
        self.wait_settled()
        snap = self.engine.snapshot()
        reborn = self._txn(snap, "reborn")
        self.assertEqual(reborn["state"], "offered")
        self.assertEqual(reborn["offer"]["yiaddr"], "10.0.1.11")
        self.assertEqual(reborn["alloc"]["source"], "requested")
        book = self._book(snap)
        lease_11 = next(l for l in book["leases"] if l["ip"] == "10.0.1.11")
        self.assertEqual(lease_11["client_id"], "reborn")
        self.assertEqual(lease_11["phase"], "offered")

        # The other pool address is still available to a fresh client.
        self.engine.submit_request(
            {"client_id": "fresh", "mac": "02:00:00:00:00:22", "networks": ["LAN1"]}
        )
        self.wait_settled()
        snap = self.engine.snapshot()
        fresh = self._txn(snap, "fresh")
        self.assertEqual(fresh["offer"]["yiaddr"], "10.0.1.12")
        owners = {l["ip"]: l["client_id"] for l in self._book(snap)["leases"]}
        self.assertEqual(owners, {"10.0.1.11": "reborn", "10.0.1.12": "fresh"})

    def test_guided_scenarios_all_report_success(self):
        report = self.engine.run_scenario({"name": "all"})
        self.assertTrue(report["ok"], msg=report)
        self.assertEqual([r["name"] for r in report["reports"]], ["contention", "roam", "timeout"])
        for scenario in report["reports"]:
            self.assertTrue(scenario["ok"], msg=scenario)
            self.assertTrue(scenario["checks"])


class AddressBookTests(unittest.TestCase):
    def test_fresh_holds_exclude_each_other_and_pool_full(self):
        from dhcplab.engine import AddressBook

        book = AddressBook("LAN1")
        pool = ["10.0.1.11", "10.0.1.12"]
        r1 = book.reserve(
            upstream_id="A", pool=pool, cid_hex=b"c1".hex(), client_id="c1", mac="m1",
            txn_id="T1", xid=1, now_ms=1,
        )
        r2 = book.reserve(
            upstream_id="A", pool=pool, cid_hex=b"c2".hex(), client_id="c2", mac="m2",
            txn_id="T2", xid=2, now_ms=2,
        )
        self.assertEqual((r1.ip, r2.ip), ("10.0.1.11", "10.0.1.12"))
        r3 = book.reserve(
            upstream_id="A", pool=pool, cid_hex=b"c3".hex(), client_id="c3", mac="m3",
            txn_id="T3", xid=3, now_ms=3,
        )
        self.assertIsNone(r3)
        self.assertEqual(book.stats["pool_full"], 1)

    def test_reuse_hold_release_keeps_committed_address(self):
        from dhcplab.engine import AddressBook

        book = AddressBook("LAN1")
        pool_a = ["10.0.1.11", "10.0.1.12"]
        pool_b = ["10.0.1.10", "10.0.1.11"]
        r1 = book.reserve(
            upstream_id="A", pool=pool_a, cid_hex=b"roam".hex(), client_id="roam", mac="m",
            txn_id="T1", xid=1, now_ms=1,
        )
        self.assertEqual(r1.ip, "10.0.1.11")
        book.commit(r1.hold_key, now_ms=2)
        # Same client, other upstream whose pool contains the committed address.
        r2 = book.reserve(
            upstream_id="B", pool=pool_b, cid_hex=b"roam".hex(), client_id="roam", mac="m",
            txn_id="T2", xid=2, now_ms=3,
        )
        self.assertTrue(r2.reused)
        self.assertEqual(r2.ip, "10.0.1.11")
        # That reuse request dies before its OFFER: only the per-request hold
        # is dropped; the earlier OFFER occupancy survives until reset.
        released = book.release(r2.hold_key)
        self.assertFalse(released["lease_removed"])
        self.assertIn("10.0.1.11", book.leases)
        self.assertEqual(book.leases["10.0.1.11"].phase, "offered")
        # Another client on B must skip the occupied shared address.
        r3 = book.reserve(
            upstream_id="B", pool=pool_b, cid_hex=b"other".hex(), client_id="other", mac="m2",
            txn_id="T3", xid=3, now_ms=4,
        )
        self.assertEqual(r3.ip, "10.0.1.10")

    def test_release_new_hold_returns_address(self):
        from dhcplab.engine import AddressBook

        book = AddressBook("LAN1")
        r1 = book.reserve(
            upstream_id="A", pool=["10.0.1.11"], cid_hex=b"c".hex(), client_id="c", mac="m",
            txn_id="T1", xid=1, now_ms=1,
        )
        self.assertIn("10.0.1.11", book.leases)
        info = book.release(r1.hold_key)
        self.assertTrue(info["lease_removed"])
        self.assertNotIn("10.0.1.11", book.leases)
        # The address can be reserved again immediately.
        r2 = book.reserve(
            upstream_id="A", pool=["10.0.1.11"], cid_hex=b"d".hex(), client_id="d", mac="m",
            txn_id="T2", xid=2, now_ms=2,
        )
        self.assertEqual(r2.ip, "10.0.1.11")


class HTTPTests(unittest.TestCase):
    """Spawns the real HTTP server on an ephemeral port."""

    @classmethod
    def setUpClass(cls):
        import json
        import urllib.request

        from dhcplab.server import Handler, load_config
        from http.server import ThreadingHTTPServer

        cls.engine = Engine(load_config(str(CONFIG)))
        cls.engine.start()
        handler_cls = type("BoundHandler", (Handler,), {"engine": cls.engine})
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.engine.stop()

    def post(self, path, payload):
        import json
        import urllib.request

        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())

    def get(self, path):
        import json
        import urllib.request

        with urllib.request.urlopen(self.base + path, timeout=10) as resp:
            return json.loads(resp.read())

    def test_http_flow(self):
        s = self.get("/api/state")
        self.assertIn("networks", s)
        r = self.post("/api/request", {"xid": "0xBEEF", "client_id": "http", "networks": "both"})
        self.assertEqual(r["xid"], 0xBEEF)
        time.sleep(0.9)
        s = self.get("/api/state")
        offered = [t for t in s["transactions"] if t["state"] == "offered"]
        self.assertEqual(len(offered), 2)

    def test_http_validation(self):
        import urllib.error

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post("/api/request", {"xid": "0", "client_id": "bad"})
        self.assertEqual(ctx.exception.code, 400)

    def test_http_scenario_endpoint(self):
        report = self.post("/api/scenario", {"name": "timeout"})
        self.assertEqual(report["name"], "timeout")
        self.assertTrue(report["ok"], msg=report)
        self.assertTrue(all(c["ok"] for c in report["checks"]))
        state = self.get("/api/state")
        self.assertIn("address_books", state)
        book = next(b for b in state["address_books"] if b["id"] == "LAN1")
        self.assertEqual(book["intersection"], ["10.0.1.11"])

    def test_static_ui_served(self):
        import urllib.request

        with urllib.request.urlopen(self.base + "/", timeout=10) as resp:
            body = resp.read().decode()
        self.assertIn("双隔离网", body)
        self.assertIn("/app.js", body)


if __name__ == "__main__":
 unittest.main()
