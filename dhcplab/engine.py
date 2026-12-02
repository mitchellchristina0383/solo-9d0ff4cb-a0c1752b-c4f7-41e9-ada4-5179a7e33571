"""DHCP relay lab engine.

Traffic is real UDP over loopback, but shaped like two isolated networks:

    client socket (per net)  ->  relay socket (per net)  ->  upstream server
    client socket (per net)  <-  relay socket (per net)  <-  upstream server

The relay adds ``giaddr`` (its logical gateway address); the shared upstream
server selects a scope by ``giaddr`` and replies to the relay's source address.
The relay forwards only while the transaction is pending, which is what makes
late OFFERs get dropped once a transaction completed or timed out.

Everything is driven by one asyncio loop in a background thread.  The HTTP
layer talks to it through ``run_coroutine_threadsafe``.
"""

from __future__ import annotations

import asyncio
import copy
import datetime
import ipaddress
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import dhcp

DEFAULT_TIMEOUT_MS = 1500
MAX_TIMEOUT_MS = 20000
MAX_DELAY_MS = 10000
MAX_EVENTS = 1200
MAX_TXNS = 400

# Human-readable names for how an address was selected from the shared book.
SOURCE_TEXT = {
    "pool": "共享池顺序分配",
    "client-affinity": "客户端跨端原址沿用",
    "requested": "按请求地址(option 50)分配",
    "requested-client": "按请求地址沿用该客户端原址",
}


class ConfigError(ValueError):
    """Raised when the lab configuration is inconsistent."""


@dataclass
class Scope:
    net_id: str
    pool: list[str]
    router: list[str]
    dns: list[str]
    lease_time: int
    renewal_time: int


@dataclass
class ServerRuntime:
    id: str
    label: str
    host: str
    port: int
    server_ip: str
    delay_ms: int
    initial_delay_ms: int
    scopes: dict[str, Scope] = field(default_factory=dict)
    transport: asyncio.DatagramTransport | None = None
    stats: dict[str, int] = field(
        default_factory=lambda: {
            "received": 0,
            "offered": 0,
            "dropped": 0,
            "pool_full": 0,
            "aborted": 0,
        }
    )

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class LeaseRecord:
    """One occupied address in a network's shared address book.

    ``phase="hold"`` is a provisional reservation made when the upstream
    received the DISCOVER (before the delayed OFFER is sent); ``phase="offered"``
    means an OFFER carrying this address has actually been emitted.  Offered
    addresses stay occupied until the lab is reset, even across upstream
    switches, so the two upstreams of one network never hand the same address
    to two different clients.
    """

    ip: str
    cid_hex: str
    client_id: str
    mac: str
    upstream_id: str
    txn_id: str
    xid: int
    phase: str
    hold_key: str | None = None
    created_ms: int = 0
    offered_ms: int | None = None


@dataclass
class Hold:
    """A per-transaction provisional hold (keyed by transaction id)."""

    key: str
    ip: str
    cid_hex: str
    txn_id: str
    upstream_id: str
    kind: str  # "new" = fresh pool address; "reuse" = the client's own old address
    source: str  # "pool" | "client-affinity" | "requested" | "requested-client"
    created_ms: int = 0


@dataclass
class Reservation:
    ip: str
    hold_key: str
    reused: bool
    source: str
    kind: str


class AddressBook:
    """Shared occupation record for one network, used by every upstream.

    The pools themselves stay configured per upstream (and may overlap); this
    book is the single source of truth for which addresses are currently
    held/offered in the network.  It also remembers, per client identifier, the
    addresses this round was given, so a request arriving at the other upstream
    after a switch reuses the same address whenever that address belongs to the
    answering pool.
    """

    def __init__(self, net_id: str):
        self.net_id = net_id
        # ip -> authoritative lease (at most one owner per address)
        self.leases: dict[str, LeaseRecord] = {}
        # hold key (transaction id) -> provisional hold
        self.holds: dict[str, Hold] = {}
        # cid_hex -> addresses ever offered to that client this round (oldest first)
        self.client_addrs: dict[str, list[str]] = {}
        # per-upstream round-robin cursors over that upstream's own pool
        self.cursors: dict[str, int] = {}
        self.stats: dict[str, int] = {
            "reserved": 0,
            "offered": 0,
            "released": 0,
            "pool_full": 0,
        }

    def reserve(
        self,
        *,
        upstream_id: str,
        pool: list[str],
        cid_hex: str,
        client_id: str,
        mac: str,
        txn_id: str,
        xid: int,
        requested_ip: str | None = None,
        now_ms: int,
    ) -> Reservation | None:
        """Reserve an address for one DISCOVER.

        Returns ``None`` when the answering pool has no address that can be
        used (every candidate is occupied by the shared record).  The
        reservation is installed immediately so concurrent requests contend
        in arrival order.
        """
        if not pool:
            self.stats["pool_full"] += 1
            return None

        chosen: str | None = None
        kind = "new"
        source = "pool"

        # 1) An explicit DHCP Requested-IP option, if usable.
        if requested_ip is not None and requested_ip in pool:
            owner = self.leases.get(requested_ip)
            if owner is None:
                chosen = requested_ip
                source = "requested"
            elif owner.cid_hex == cid_hex:
                chosen = requested_ip
                kind = "reuse"
                source = "requested-client"
            # owned by another client -> fall through to normal allocation

        # 2) Client affinity: an address this client already holds/offered
        #    this round and that lies in the answering upstream's pool.
        if chosen is None:
            for ip in reversed(self.client_addrs.get(cid_hex, [])):
                if ip in pool:
                    chosen = ip
                    kind = "reuse"
                    source = "client-affinity"
                    break
        if chosen is None:
            for ip, rec in self.leases.items():
                if rec.cid_hex == cid_hex and ip in pool:
                    chosen = ip
                    kind = "reuse"
                    source = "client-affinity"
                    break

        # 3) Fresh allocation from this upstream's pool, skipping every
        #    address occupied in the shared book (holds and offered leases).
        if chosen is None:
            used = set(self.leases)
            cursor = self.cursors.get(upstream_id, 0)
            for offset in range(len(pool)):
                candidate = pool[(cursor + offset) % len(pool)]
                if candidate not in used:
                    chosen = candidate
                    self.cursors[upstream_id] = (cursor + offset + 1) % len(pool)
                    break

        if chosen is None:
            self.stats["pool_full"] += 1
            return None

        existing = self.leases.get(chosen)
        if existing is None:
            self.leases[chosen] = LeaseRecord(
                ip=chosen,
                cid_hex=cid_hex,
                client_id=client_id,
                mac=mac,
                upstream_id=upstream_id,
                txn_id=txn_id,
                xid=xid,
                phase="hold",
                hold_key=txn_id,
                created_ms=now_ms,
            )
        else:
            # Reusing an address already leased to the same client (an earlier
            # OFFER this round, or a still-live hold of another request).
            existing.hold_key = txn_id
            if existing.client_id in ("", None):
                existing.client_id = client_id
            if not existing.mac:
                existing.mac = mac

        self.holds[txn_id] = Hold(
            key=txn_id,
            ip=chosen,
            cid_hex=cid_hex,
            txn_id=txn_id,
            upstream_id=upstream_id,
            kind=kind,
            source=source,
            created_ms=now_ms,
        )
        self.stats["reserved"] += 1
        return Reservation(
            ip=chosen, hold_key=txn_id, reused=(kind == "reuse"), source=source, kind=kind
        )

    def is_alive(self, hold_key: str) -> bool:
        return hold_key in self.holds

    def commit(self, hold_key: str, *, now_ms: int) -> LeaseRecord | None:
        """Turn a provisional hold into a committed OFFER occupancy."""
        hold = self.holds.pop(hold_key, None)
        if hold is None:
            return None
        rec = self.leases.get(hold.ip)
        if rec is not None:
            rec.phase = "offered"
            rec.hold_key = None
            rec.upstream_id = hold.upstream_id
            rec.txn_id = hold.txn_id
            rec.offered_ms = now_ms
            addrs = self.client_addrs.setdefault(hold.cid_hex, [])
            if hold.ip not in addrs:
                addrs.append(hold.ip)
        self.stats["offered"] += 1
        return rec

    def release(self, hold_key: str) -> dict[str, Any]:
        """Release a hold because the transaction died before the OFFER.

        A freshly reserved address (``kind="new"``, still in ``hold`` phase)
        is removed from the occupancy record and returned to the pool.  A
        reuse of an address that was already OFFERed to this client in an
        earlier round keeps that committed occupancy (OFFERed addresses
        survive until reset); only the per-request hold is dropped.
        """
        hold = self.holds.pop(hold_key, None)
        if hold is None:
            return {"ip": None, "lease_removed": False, "kind": None}
        lease_removed = False
        rec = self.leases.get(hold.ip)
        if (
            hold.kind == "new"
            and rec is not None
            and rec.phase == "hold"
            and rec.hold_key == hold_key
        ):
            self.leases.pop(hold.ip, None)
            lease_removed = True
        elif rec is not None and rec.hold_key == hold_key:
            rec.hold_key = None
        self.stats["released"] += 1
        return {"ip": hold.ip, "lease_removed": lease_removed, "kind": hold.kind}

    def reset(self) -> None:
        self.leases.clear()
        self.holds.clear()
        self.client_addrs.clear()
        self.cursors.clear()
        for key in self.stats:
            self.stats[key] = 0


@dataclass
class NetworkRuntime:
    id: str
    label: str
    subnet: str
    relay_ip: str
    relay_host: str
    relay_port: int
    client_host: str
    upstream_id: str
    initial_upstream_id: str
    relay_transport: asyncio.DatagramTransport | None = None
    client_transport: asyncio.DatagramTransport | None = None
    client_port: int = 0
    stats: dict[str, int] = field(
        default_factory=lambda: {
            "submitted": 0,
            "offered": 0,
            "timed_out": 0,
            "late_dropped": 0,
            "wrong_subnet": 0,
            "no_address": 0,
        }
    )

    @property
    def relay_endpoint(self) -> str:
        return f"{self.relay_host}:{self.relay_port}"

    @property
    def client_endpoint(self) -> str:
        return f"{self.client_host}:{self.client_port}"

    @property
    def subnet_mask(self) -> str:
        return str(ipaddress.ip_network(self.subnet).netmask)


def _parse_ip_list(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        value = [value]
    out = []
    for item in value:
        try:
            out.append(str(ipaddress.IPv4Address(str(item))))
        except ValueError as exc:
            raise ConfigError(f"invalid IPv4 address {item!r}") from exc
    return out


def _parse_pool(value: Any) -> list[str]:
    if isinstance(value, str) and "-" in value:
        start_s, end_s = [p.strip() for p in value.split("-", 1)]
        try:
            start = int(ipaddress.IPv4Address(start_s))
            end = int(ipaddress.IPv4Address(end_s))
        except ValueError as exc:
            raise ConfigError(f"invalid address pool {value!r}") from exc
        if end < start:
            raise ConfigError(f"address pool runs backwards: {value!r}")
        if end - start + 1 > 256:
            raise ConfigError("address pool larger than 256 addresses")
        return [str(ipaddress.IPv4Address(n)) for n in range(start, end + 1)]
    if isinstance(value, list):
        return [str(ipaddress.IPv4Address(str(item))) for item in value]
    raise ConfigError(f"invalid address pool {value!r}")


def _parse_mac(text: str) -> bytes:
    cleaned = text.strip().replace("-", ":").replace(".", ":")
    parts = cleaned.split(":")
    if len(parts) == 1 and len(cleaned) == 12:
        parts = [cleaned[i : i + 2] for i in range(0, 12, 2)]
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"MAC 地址格式无效：{text!r}（示例 02:00:00:00:00:01）")
    try:
        return bytes(int(p, 16) for p in parts)
    except ValueError as exc:
        raise ValueError(f"MAC 地址格式无效：{text!r}") from exc


def parse_xid(value: Any) -> int:
    if value is None or value == "":
        return random.randint(1, 0xFFFFFFFF)
    if isinstance(value, bool):
        raise ValueError("事务号无效")
    if isinstance(value, int):
        xid = value
    else:
        text = str(value).strip()
        try:
            xid = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError:
            try:
                xid = int(text, 16)
            except ValueError as exc:
                raise ValueError(f"事务号无效：{value!r}") from exc
    if not 1 <= xid <= 0xFFFFFFFF:
        raise ValueError("事务号必须在 1..4294967295 之间")
    return xid


def _now_ms() -> int:
    return int(time.time() * 1000)


def _clock() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]


class Engine:
    def __init__(self, config: dict[str, Any]):
        self._config = copy.deepcopy(config)
        self.lab = dict(self._config.get("lab") or {})
        self.default_timeout_ms = int(self.lab.get("default_timeout_ms", DEFAULT_TIMEOUT_MS))
        self.max_timeout_ms = int(self.lab.get("max_timeout_ms", MAX_TIMEOUT_MS))
        self.max_delay_ms = int(self.lab.get("max_delay_ms", MAX_DELAY_MS))
        self.default_client_id = str(self.lab.get("default_client_id", "lab-client-01"))
        self.default_mac = str(self.lab.get("default_mac", "02:00:00:00:00:01"))
        try:
            _parse_mac(self.default_mac)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc

        if not 1 <= self.default_timeout_ms <= self.max_timeout_ms:
            raise ConfigError("default_timeout_ms outside 1..max_timeout_ms")

        self.upstreams: dict[str, ServerRuntime] = {}
        self.networks: dict[str, NetworkRuntime] = {}
        self.giaddr_to_net: dict[str, str] = {}
        self.server_by_port: dict[int, ServerRuntime] = {}

        # Event/transaction bookkeeping must exist before _parse(), which may
        # emit configuration warnings.
        self.events: list[dict[str, Any]] = []
        self.txns: dict[str, dict[str, Any]] = {}
        self.pending: dict[tuple[str, tuple[int, bytes]], str] = {}
        self.by_key: dict[tuple[str, tuple[int, bytes]], str] = {}
        self._timers: set[asyncio.TimerHandle] = set()
        self._seq = 0
        self._batch_no = 0
        self._txn_no = 0
        self.epoch = 0

        self.loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._start_error: BaseException | None = None

        self._parse(config)

        # One shared address book per network; every upstream serving that
        # network reserves/commits through the same record.
        self.books: dict[str, AddressBook] = {
            net_id: AddressBook(net_id) for net_id in self.networks
        }

    @property
    def raw_config(self) -> dict[str, Any]:
        return copy.deepcopy(self._config)

    # ---------------------------------------------------------------- config
    def _parse(self, config: dict[str, Any]) -> None:
        raw_upstreams = config.get("upstreams")
        raw_networks = config.get("networks")
        if not isinstance(raw_upstreams, list) or not raw_upstreams:
            raise ConfigError("配置缺少 upstreams")
        if not isinstance(raw_networks, list) or not raw_networks:
            raise ConfigError("配置缺少 networks")

        for raw in raw_upstreams:
            uid = str(raw.get("id") or "")
            if not uid or uid in self.upstreams:
                raise ConfigError(f"上游 id 缺失或重复：{uid!r}")
            try:
                server_ip = str(ipaddress.IPv4Address(str(raw.get("server_ip"))))
            except ValueError as exc:
                raise ConfigError(f"上游 {uid} 的 server_ip 无效") from exc
            delay = int(raw.get("delay_ms", 400))
            if not 0 <= delay <= self.max_delay_ms:
                raise ConfigError(f"上游 {uid} 的 delay_ms 超出 0..{self.max_delay_ms}")
            scopes: dict[str, Scope] = {}
            for net_id, raw_scope in (raw.get("scopes") or {}).items():
                scope = self._parse_scope(str(net_id), raw_scope)
                scopes[str(net_id)] = scope
            self.upstreams[uid] = ServerRuntime(
                id=uid,
                label=str(raw.get("label") or uid),
                host=str(raw.get("listen_host") or "127.0.0.1"),
                port=int(raw.get("listen_port") or 0),
                server_ip=server_ip,
                delay_ms=delay,
                initial_delay_ms=delay,
                scopes=scopes,
            )

        for raw in raw_networks:
            nid = str(raw.get("id") or "")
            if not nid or nid in self.networks:
                raise ConfigError(f"网络 id 缺失或重复：{nid!r}")
            try:
                net = ipaddress.ip_network(str(raw.get("subnet")), strict=True)
            except ValueError as exc:
                raise ConfigError(f"网络 {nid} 的 subnet 无效") from exc
            if net.version != 4:
                raise ConfigError(f"网络 {nid} 仅支持 IPv4")
            try:
                relay_ip = str(ipaddress.IPv4Address(str(raw.get("relay_ip"))))
            except ValueError as exc:
                raise ConfigError(f"网络 {nid} 的 relay_ip 无效") from exc
            if ipaddress.IPv4Address(relay_ip) not in net:
                raise ConfigError(f"网络 {nid} 的 relay_ip 不在 subnet 内")
            upstream_id = str(raw.get("upstream") or "")
            if upstream_id not in self.upstreams:
                raise ConfigError(f"网络 {nid} 引用了不存在的上游 {upstream_id!r}")
            self.networks[nid] = NetworkRuntime(
                id=nid,
                label=str(raw.get("label") or nid),
                subnet=str(net),
                relay_ip=relay_ip,
                relay_host=str(raw.get("listen_host") or "127.0.0.1"),
                relay_port=int(raw.get("listen_port") or 0),
                client_host=str(raw.get("client_host") or raw.get("listen_host") or "127.0.0.1"),
                upstream_id=upstream_id,
                initial_upstream_id=upstream_id,
            )
            if relay_ip in self.giaddr_to_net:
                raise ConfigError(f"relay_ip 重复：{relay_ip}")
            self.giaddr_to_net[relay_ip] = nid

        # Cross-check scopes: every scope must belong to a known network and
        # the pool must fit inside that network's subnet.
        for server in self.upstreams.values():
            for net_id, scope in server.scopes.items():
                net = self.networks.get(net_id)
                if net is None:
                    raise ConfigError(f"上游 {server.id} 配置了未知网络作用域 {net_id!r}")
                cidr = ipaddress.ip_network(net.subnet)
                for ip in scope.pool:
                    if ipaddress.IPv4Address(ip) not in cidr:
                        raise ConfigError(f"上游 {server.id} 的作用域 {net_id} 地址池越界：{ip}")

        # Both example servers should serve both scopes for a seamless move.
        for server in self.upstreams.values():
            missing = [nid for nid in self.networks if nid not in server.scopes]
            if missing:
                self._emit(
                    "config",
                    "warn",
                    f"上游 {server.label} 未配置这些网络的作用域：{', '.join(missing)}；"
                    "切到该上游后相应网络将无人应答",
                    upstream=server,
                )

    def _parse_scope(self, net_id: str, raw: Any) -> Scope:
        if not isinstance(raw, dict):
            raise ConfigError(f"网络 {net_id} 的作用域必须是对象")
        pool = _parse_pool(raw.get("pool"))
        if not pool:
            raise ConfigError(f"网络 {net_id} 的作用域地址池为空")
        router = _parse_ip_list(raw.get("router"))
        dns = _parse_ip_list(raw.get("dns"))
        lease_time = int(raw.get("lease_time", 600))
        renewal_time = int(raw.get("renewal_time", max(1, lease_time // 2)))
        return Scope(
            net_id=net_id,
            pool=pool,
            router=router,
            dns=dns,
            lease_time=lease_time,
            renewal_time=renewal_time,
        )

    # ------------------------------------------------------------- lifecycle
    def start(self, wait_seconds: float = 10.0) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._ready.clear()
        self._start_error = None
        self._thread = threading.Thread(target=self._thread_main, name="dhcplab-engine", daemon=True)
        self._thread.start()
        if not self._ready.wait(wait_seconds):
            raise RuntimeError("DHCP 引擎启动超时")
        if self._start_error:
            raise self._start_error

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        self.loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._async_init())
        except BaseException as exc:  # noqa: BLE001 - forwarded to start()
            self._start_error = exc
            self._ready.set()
            loop.close()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            try:
                loop.run_until_complete(self._async_stop())
            finally:
                loop.close()

    async def _async_init(self) -> None:
        for server in self.upstreams.values():
            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda s=server: ServerProtocol(self, s),
                local_addr=(server.host, server.port),
            )
            server.transport = transport  # type: ignore[assignment]
            server.port = transport.get_extra_info("sockname")[1]
            self.server_by_port[server.port] = server

        for net in self.networks.values():
            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda n=net: RelayProtocol(self, n),
                local_addr=(net.relay_host, net.relay_port),
            )
            net.relay_transport = transport  # type: ignore[assignment]
            net.relay_port = transport.get_extra_info("sockname")[1]

        for net in self.networks.values():
            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda n=net: ClientProtocol(self, n),
                local_addr=(net.client_host, 0),
            )
            net.client_transport = transport  # type: ignore[assignment]
            net.client_port = transport.get_extra_info("sockname")[1]

        self._emit(
            "ready",
            "info",
            "演练引擎已启动："
            + "；".join(
                f"{n.label} 中转 {n.relay_endpoint}，终端 {n.client_endpoint}"
                for n in self.networks.values()
            ),
        )

    async def _async_stop(self) -> None:
        for handle in list(self._timers):
            handle.cancel()
        self._timers.clear()
        for net in self.networks.values():
            for attr in ("relay_transport", "client_transport"):
                transport = getattr(net, attr)
                if transport is not None:
                    transport.close()
                    setattr(net, attr, None)
        for server in self.upstreams.values():
            if server.transport is not None:
                server.transport.close()
                server.transport = None

    def stop(self) -> None:
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        if self._thread:
            self._thread.join(timeout=5)

    # ----------------------------------------------------------- thread API
    def _call(self, coro: Any, timeout: float = 8.0) -> Any:
        if not self.loop or not self.loop.is_running():
            raise RuntimeError("DHCP 引擎未运行")
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return future.result(timeout=timeout)
        except TimeoutError:
            future.cancel()
            raise RuntimeError("DHCP 引擎响应超时") from None

    def snapshot(self) -> dict[str, Any]:
        return self._call(self._snapshot())

    def submit_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._submit(payload))

    def switch_route(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._switch(payload))

    def set_delay(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._set_delay(payload))

    def reset(self) -> dict[str, Any]:
        return self._call(self._reset())

    # ---------------------------------------------------------------- events
    def _emit(
        self,
        kind: str,
        level: str,
        message: str,
        *,
        network: NetworkRuntime | None = None,
        txn: dict[str, Any] | None = None,
        upstream: ServerRuntime | None = None,
    ) -> None:
        self._seq += 1
        event = {
            "seq": self._seq,
            "ts_ms": _now_ms(),
            "clock": _clock(),
            "kind": kind,
            "level": level,
            "message": message,
            "network": network.id if network else (txn.get("network") if txn else None),
            "network_label": network.label
            if network
            else (txn.get("network_label") if txn else None),
            "txn": txn.get("id") if txn else None,
            "batch": txn.get("batch") if txn else None,
            "upstream": upstream.id if upstream else (txn.get("upstream_id") if txn else None),
        }
        self.events.append(event)
        if len(self.events) > MAX_EVENTS:
            del self.events[: len(self.events) - MAX_EVENTS]

    def _schedule(self, delay_ms: float, callback: Callable[..., None], *args: Any) -> Any:
        assert self.loop is not None
        holder: dict[str, Any] = {}

        def runner() -> None:
            handle = holder.get("handle")
            if handle is not None:
                self._timers.discard(handle)
            callback(*args)

        handle = self.loop.call_later(max(0.0, delay_ms / 1000.0), runner)
        holder["handle"] = handle
        self._timers.add(handle)
        return handle

    def _cancel(self, handle: Any | None) -> None:
        if handle is None:
            return
        handle.cancel()
        self._timers.discard(handle)

    # ---------------------------------------------------------------- submit
    async def _submit(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        requested = payload.get("networks", ["both"])
        if requested == "both" or requested is None or requested == []:
            nets = list(self.networks.values())
        else:
            if not isinstance(requested, list):
                raise ValueError("networks 必须是网络 id 列表或 \"both\"")
            nets = []
            for nid in requested:
                net = self.networks.get(str(nid))
                if net is None:
                    raise ValueError(f"未知网络：{nid!r}")
                if net not in nets:
                    nets.append(net)
            if not nets:
                raise ValueError("至少选择一个网络")

        client_id = str(payload.get("client_id") or self.default_client_id)
        try:
            cid_bytes = client_id.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("客户端标识必须是 UTF-8 文本") from exc
        if not cid_bytes or len(cid_bytes) > 250:
            raise ValueError("客户端标识长度必须在 1..250 字节之间")

        mac_text = str(payload.get("mac") or self.default_mac)
        chaddr = _parse_mac(mac_text)
        xid = parse_xid(payload.get("xid"))

        timeout_ms = int(payload.get("timeout_ms") or self.default_timeout_ms)
        if not 100 <= timeout_ms <= self.max_timeout_ms:
            raise ValueError(f"超时必须为 100..{self.max_timeout_ms} 毫秒")

        requested_ip: str | None = None
        if payload.get("requested_ip"):
            requested_ip = str(ipaddress.IPv4Address(str(payload["requested_ip"])))

        for net in nets:
            key = (xid, cid_bytes)
            if (net.id, key) in self.pending:
                raise ValueError(
                    f"{net.label} 已有相同事务号与客户端标识的请求在途；请等待其完成或超时"
                )

        self._batch_no += 1
        batch = f"B{self._batch_no}"
        created = _now_ms()
        created_ids: list[str] = []
        for net in nets:
            self._txn_no += 1
            txn_id = f"T{self._txn_no}"
            upstream = self.upstreams[net.upstream_id]
            key = (xid, cid_bytes)
            timeout_handle = self._schedule(
                timeout_ms, self._on_timeout, txn_id, self.epoch
            )
            txn: dict[str, Any] = {
                "id": txn_id,
                "batch": batch,
                "network": net.id,
                "network_label": net.label,
                "xid": xid,
                "xid_hex": f"0x{xid:08x}",
                "client_id": client_id,
                "client_id_hex": cid_bytes.hex(),
                "mac": mac_text,
                "chaddr": chaddr,
                "cid_bytes": cid_bytes,
                "state": "pending",
                "upstream_id": upstream.id,
                "upstream_label": upstream.label,
                "upstream_endpoint": upstream.endpoint,
                "upstream_server_ip": upstream.server_ip,
                "created_ms": created,
                "deadline_ms": created + timeout_ms,
                "timeout_ms": timeout_ms,
                "completed_ms": None,
                "offered_ms": None,
                "latency_ms": None,
                "offer": None,
                "client_addr": None,
                "relay_seen_ms": None,
                "relay_replied_ms": None,
                "late_discards": 0,
                "_timeout_handle": timeout_handle,
            }
            self.txns[txn_id] = txn
            self.pending[(net.id, key)] = txn_id
            self.by_key[(net.id, key)] = txn_id
            net.stats["submitted"] += 1
            created_ids.append(txn_id)
            self._emit(
                "submit",
                "info",
                f"{net.label} 发送 DISCOVER → {upstream.label}"
                f"（{upstream.endpoint}，server-id {upstream.server_ip}），"
                f"xid {txn['xid_hex']}，client {client_id}",
                network=net,
                txn=txn,
                upstream=upstream,
            )
            assert net.client_transport is not None
            discover = dhcp.encode_discover(
                xid=xid,
                chaddr=chaddr,
                client_id=cid_bytes,
                requested_ip=requested_ip,
            )
            net.client_transport.sendto(discover, (net.relay_host, net.relay_port))

        self._prune_txns()
        return {"batch": batch, "xid": xid, "xid_hex": f"0x{xid:08x}", "txns": created_ids}

    def _prune_txns(self) -> None:
        if len(self.txns) <= MAX_TXNS:
            return
        for txn_id, txn in list(self.txns.items()):
            if txn["state"] == "pending":
                continue
            self.txns.pop(txn_id, None)
            key = (txn["xid"], txn["cid_bytes"])
            if self.by_key.get((txn["network"], key)) == txn_id:
                self.by_key.pop((txn["network"], key), None)
            if len(self.txns) <= MAX_TXNS:
                break

    # ---------------------------------------------------------------- relay
    def on_client_discover(self, net: NetworkRuntime, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPDISCOVER:
            self._emit("relay_drop", "warn", f"{net.label} 中转收到非 DISCOVER 报文，已忽略", network=net)
            return
        cid = msg.client_identifier or msg.chaddr
        key = (msg.xid, cid)
        txn_id = self.pending.get((net.id, key))
        if txn_id is None:
            latest = self.by_key.get((net.id, key))
            txn = self.txns.get(latest) if latest else None
            self._late_drop(net, txn, "中转未找到进行中的事务", sender="客户端")
            return
        txn = self.txns[txn_id]
        if txn["state"] != "pending":
            self._late_drop(net, txn, "事务已结束", sender="客户端")
            return
        if ipaddress.IPv4Address(msg.giaddr) != ipaddress.IPv4Address("0.0.0.0"):
            self._emit(
                "relay_drop",
                "warn",
                f"{net.label} 中转收到客户端报文却带 giaddr {msg.giaddr}（应为 0.0.0.0），已丢弃",
                network=net,
                txn=txn,
            )
            return
        if (addr[0], addr[1]) != (net.client_host, net.client_port):
            self._emit(
                "relay_drop",
                "warn",
                f"{net.label} 中转收到非本网终端的报文 {addr[0]}:{addr[1]}，已丢弃",
                network=net,
                txn=txn,
            )
            return
        upstream = self.upstreams[txn["upstream_id"]]
        if upstream.transport is None:
            self._emit("relay_drop", "warn", f"上游 {upstream.label} 不可用", network=net, txn=txn)
            return
        txn["client_addr"] = addr
        txn["relay_seen_ms"] = _now_ms()
        forwarded = dhcp.encode_discover(
            xid=msg.xid,
            chaddr=msg.chaddr,
            client_id=cid,
            requested_ip=msg.option_ip(dhcp.OPT_REQUESTED_IP),
            broadcast=bool(msg.flags & dhcp.BROADCAST_FLAG),
            giaddr=net.relay_ip,
        )
        assert net.relay_transport is not None
        net.relay_transport.sendto(forwarded, (upstream.host, upstream.port))
        self._emit(
            "relay_fwd",
            "info",
            f"{net.label} 中转收到客户端 DISCOVER，加上 giaddr {net.relay_ip} "
            f"→ {upstream.label}（{upstream.endpoint}）",
            network=net,
            txn=txn,
            upstream=upstream,
        )

    # --------------------------------------------------------------- server
    def on_server_datagram(self, server: ServerRuntime, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPDISCOVER:
            return
        net_id = self.giaddr_to_net.get(msg.giaddr)
        scope = server.scopes.get(net_id) if net_id else None
        if scope is None:
            server.stats["dropped"] += 1
            self._emit(
                "server_drop",
                "warn",
                f"{server.label} 收到 DISCOVER，但 giaddr {msg.giaddr} 无对应作用域，未应答",
                upstream=server,
            )
            return
        net = self.networks[net_id]
        server.stats["received"] += 1
        cid = msg.client_identifier or msg.chaddr
        key = (msg.xid, cid)
        pending_id = self.pending.get((net_id, key))
        txn = self.txns.get(pending_id) if pending_id else None

        # Reserve an address in the network's SHARED book right away, so the
        # contention order is fixed when DISCOVERs arrive (before the delayed
        # OFFER timer).  Both upstreams of this network go through this book.
        book = self.books[net_id]
        txn_id = txn["id"] if txn is not None else f"ext-{msg.xid:08x}-{cid.hex()[:8]}"
        requested_ip = msg.option_ip(dhcp.OPT_REQUESTED_IP)
        reservation = book.reserve(
            upstream_id=server.id,
            pool=scope.pool,
            cid_hex=cid.hex(),
            client_id=txn["client_id"] if txn is not None else cid.decode("utf-8", "replace"),
            mac=txn["mac"] if txn is not None else "",
            txn_id=txn_id,
            xid=msg.xid,
            requested_ip=requested_ip,
            now_ms=_now_ms(),
        )

        if reservation is None:
            server.stats["pool_full"] += 1
            occupied = ", ".join(
                f"{ip}→{rec.client_id or rec.cid_hex[:8]}"
                for ip, rec in sorted(book.leases.items())
            ) or "（无）"
            self._emit(
                "server_pool_full",
                "warn",
                f"{server.label} 收到 {net.label} 的 DISCOVER（xid 0x{msg.xid:08x}），"
                f"但本上游池 {scope.pool[0]}–{scope.pool[-1]} 已无可用地址；"
                f"本网共享占址记录：{occupied}。该笔不发 OFFER，事务标记为池满未获配",
                network=net,
                txn=txn,
                upstream=server,
            )
            if txn is not None and txn["state"] == "pending":
                self._finalize_no_address(
                    txn,
                    net,
                    server,
                    f"{server.label} 的 {net.label} 地址池 {scope.pool[0]}–{scope.pool[-1]} "
                    "在共享占址记录下已无空闲地址",
                )
            return

        if txn is not None:
            txn["hold_key"] = reservation.hold_key
            txn["reserved_ip"] = reservation.ip
            txn["alloc"] = {
                "ip": reservation.ip,
                "phase": "hold",
                "source": reservation.source,
                "reused": reservation.reused,
                "upstream_id": server.id,
                "upstream_label": server.label,
            }

        if reservation.reused:
            hold_note = (
                f"沿用该客户端本轮已占地址 {reservation.ip}"
                f"（{SOURCE_TEXT.get(reservation.source, reservation.source)}）"
            )
        else:
            hold_note = f"已在本网共享占址记录中暂留 {reservation.ip}"
        self._emit(
            "server_recv",
            "info",
            f"{server.label} 收到 {net.label} 的 DISCOVER（giaddr {msg.giaddr}），"
            f"xid 0x{msg.xid:08x}，{hold_note}，将在 {server.delay_ms}ms 后发出 OFFER",
            network=net,
            txn=txn,
            upstream=server,
        )
        epoch = self.epoch
        send_handle = self._schedule(
            server.delay_ms,
            self._on_server_send,
            server,
            msg.xid,
            msg.chaddr,
            cid,
            msg.giaddr,
            addr,
            net_id,
            epoch,
            server.delay_ms,
            reservation.hold_key,
            reservation.ip,
            reservation.source,
            reservation.reused,
        )
        if txn is not None:
            txn["_server_send_handle"] = send_handle

    def _finalize_no_address(
        self,
        txn: dict[str, Any],
        net: NetworkRuntime,
        server: ServerRuntime,
        reason: str,
    ) -> None:
        """Mark a transaction as failed because no address could be reserved."""
        key = (txn["xid"], txn["cid_bytes"])
        txn["state"] = "no_address"
        txn["completed_ms"] = _now_ms()
        txn["fail_reason"] = reason
        txn["alloc"] = {
            "ip": None,
            "phase": "pool_full",
            "source": None,
            "reused": False,
            "upstream_id": server.id,
            "upstream_label": server.label,
        }
        self.pending.pop((net.id, key), None)
        self._cancel(txn.get("_timeout_handle"))
        net.stats["no_address"] += 1
        self._emit(
            "txn_no_address",
            "warn",
            f"{net.label} 事务 {txn['id']}（client {txn['client_id']}，"
            f"xid {txn['xid_hex']}）争址失败：{reason}",
            network=net,
            txn=txn,
            upstream=server,
        )

    def _on_server_send(
        self,
        server: ServerRuntime,
        xid: int,
        chaddr: bytes,
        cid: bytes,
        giaddr: str,
        relay_addr: tuple,
        net_id: str,
        epoch: int,
        delay_ms: int,
        hold_key: str,
        reserved_ip: str,
        source: str,
        reused: bool,
    ) -> None:
        if epoch != self.epoch or server.transport is None:
            return
        net = self.networks[net_id]
        scope = server.scopes[net_id]
        book = self.books[net_id]
        # The transaction may have timed out (and released the hold) before the
        # delayed OFFER timer fired.  In that case no OFFER is emitted and the
        # provisional address is already back in the shared pool.
        if not book.is_alive(hold_key):
            server.stats["aborted"] += 1
            self._emit(
                "server_abort",
                "warn",
                f"{server.label} 原定在 {delay_ms}ms 后为 xid 0x{xid:08x} 发出 OFFER"
                f"（暂留地址 {reserved_ip}），但该请求已在 OFFER 前超时，暂留地址已腾回，"
                "本次不再发送 OFFER",
                network=net,
                upstream=server,
            )
            return
        rec = book.commit(hold_key, now_ms=_now_ms())
        ip = rec.ip if rec is not None else reserved_ip
        hold_txn_id = rec.txn_id if rec is not None else hold_key
        txn = self.txns.get(hold_txn_id)
        if txn is not None and txn.get("alloc") is not None:
            txn["alloc"].update({"ip": ip, "phase": "offered", "source": source, "reused": reused})
        grant = dhcp.LeaseGrant(
            yiaddr=ip,
            subnet_mask=net.subnet_mask,
            routers=scope.router,
            dns=scope.dns,
            lease_time=scope.lease_time,
            renewal_time=scope.renewal_time,
            server_id=server.server_ip,
        )
        offer = dhcp.encode_offer(
            xid=xid,
            chaddr=chaddr,
            client_id=cid,
            grant=grant,
            giaddr=giaddr,
        )
        server.transport.sendto(offer, relay_addr)
        server.stats["offered"] += 1
        reuse_note = "，沿用客户端本轮原址" if reused else "，共享池新分配"
        self._emit(
            "server_offer",
            "ok",
            f"{server.label} 为 {net.label} 提供 {ip}{reuse_note}"
            f"（server-id {server.server_ip}，延迟 {delay_ms}ms 后发出；"
            "OFFER 已发出，该地址在重置前由本网两上游共用占址记录保留）",
            network=net,
            txn=txn,
            upstream=server,
        )

    # ---------------------------------------------------------- relay reply
    def on_relay_offer(self, net: NetworkRuntime, data: bytes, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPOFFER:
            self._emit("relay_drop", "warn", f"{net.label} 中转收到非 OFFER 报文，已忽略", network=net)
            return
        cid = msg.client_identifier or msg.chaddr
        key = (msg.xid, cid)
        pending_id = self.pending.get((net.id, key))
        latest_id = self.by_key.get((net.id, key))
        latest = self.txns.get(latest_id) if latest_id else None

        sender = self.server_by_port.get(int(addr[1]))
        if pending_id is None:
            self._late_drop(
                net,
                latest,
                "中转已没有进行中的事务",
                sender=sender.label if sender else f"{addr[0]}:{addr[1]}",
                offer_ip=msg.yiaddr,
            )
            return

        txn = self.txns[pending_id]
        if sender is None or sender.id != txn["upstream_id"]:
            self._emit(
                "source_mismatch",
                "warn",
                f"{net.label} 中转收到来源 {addr[0]}:{addr[1]} 的 OFFER，"
                f"与本事务登记的上游 {txn['upstream_label']} 不符，已丢弃",
                network=net,
                txn=txn,
            )
            return
        if txn["state"] != "pending":
            self._late_drop(net, txn, "事务已结束", sender=sender.label, offer_ip=msg.yiaddr)
            return
        if txn["client_addr"] is None:
            self._emit("relay_drop", "warn", f"{net.label} 中转缺少客户端地址，无法回送", network=net, txn=txn)
            return
        txn["relay_replied_ms"] = _now_ms()
        assert net.client_transport is not None
        net.client_transport.sendto(data, txn["client_addr"])
        self._emit(
            "relay_reply",
            "info",
            f"{net.label} 中转收到 {sender.label} 的 OFFER（{msg.yiaddr}），回送终端 {txn['client_addr'][0]}:{txn['client_addr'][1]}",
            network=net,
            txn=txn,
            upstream=sender,
        )

    # -------------------------------------------------------------- terminal
    def on_client_offer(self, net: NetworkRuntime, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPOFFER:
            return
        cid = msg.client_identifier or msg.chaddr
        key = (msg.xid, cid)
        pending_id = self.pending.get((net.id, key))
        if pending_id is None:
            latest_id = self.by_key.get((net.id, key))
            latest = self.txns.get(latest_id) if latest_id else None
            self._late_drop(net, latest, "终端收到时事务已结束", sender="中转", offer_ip=msg.yiaddr)
            return
        txn = self.txns[pending_id]
        if txn["state"] != "pending":
            self._late_drop(net, txn, "事务已结束", sender="中转", offer_ip=msg.yiaddr)
            return
        upstream = self.upstreams[txn["upstream_id"]]
        received = _now_ms()
        yiaddr = msg.yiaddr
        try:
            subnet_ok = ipaddress.IPv4Address(yiaddr) in ipaddress.ip_network(net.subnet)
        except ValueError:
            subnet_ok = False
        offer = {
            "yiaddr": yiaddr,
            "server_id": msg.option_ip(dhcp.OPT_SERVER_IDENTIFIER),
            "upstream_id": upstream.id,
            "upstream_label": upstream.label,
            "subnet_ok": subnet_ok,
            "received_ms": received,
            "latency_ms": received - txn["created_ms"],
            "lease_time": int.from_bytes(msg.options.get(dhcp.OPT_LEASE_TIME, b"\x00\x00\x00\x00"), "big"),
            "router": self._opt_ip_list(msg.options.get(dhcp.OPT_ROUTER)),
            "dns": self._opt_ip_list(msg.options.get(dhcp.OPT_DOMAIN_NAME_SERVER)),
        }
        txn["state"] = "offered"
        txn["offer"] = offer
        txn["offered_ms"] = received
        txn["completed_ms"] = received
        txn["latency_ms"] = offer["latency_ms"]
        self.pending.pop((net.id, key), None)
        self._cancel(txn.get("_timeout_handle"))
        net.stats["offered"] += 1
        level = "ok"
        suffix = ""
        if not subnet_ok:
            net.stats["wrong_subnet"] += 1
            level = "warn"
            suffix = f"，但地址不在本网 {net.subnet} 内"
        self._emit(
            "client_offer",
            level,
            f"{net.label} 终端收到 OFFER：{yiaddr}（来源 {upstream.label}，"
            f"server-id {offer['server_id']}，耗时 {offer['latency_ms']}ms）{suffix}",
            network=net,
            txn=txn,
            upstream=upstream,
        )
        if txn["upstream_id"] != net.upstream_id:
            self._emit(
                "pinned",
                "info",
                f"{net.label} 当前路由已是 {self.upstreams[net.upstream_id].label}，"
                f"但本笔按发送时登记仍由 {upstream.label} 应答（已转发请求不迁移）",
                network=net,
                txn=txn,
                upstream=upstream,
            )

    @staticmethod
    def _opt_ip_list(raw: bytes | None) -> list[str]:
        if not raw or len(raw) % 4:
            return []
        return [
            str(ipaddress.IPv4Address(raw[i : i + 4])) for i in range(0, len(raw), 4)
        ]

    # ---------------------------------------------------------------- timers
    def _on_timeout(self, txn_id: str, epoch: int) -> None:
        if epoch != self.epoch:
            return
        txn = self.txns.get(txn_id)
        if not txn or txn["state"] != "pending":
            return
        net = self.networks[txn["network"]]
        key = (txn["xid"], txn["cid_bytes"])
        txn["state"] = "timeout"
        txn["completed_ms"] = _now_ms()
        self.pending.pop((net.id, key), None)
        net.stats["timed_out"] += 1

        # The request died before (or around) the delayed OFFER.  Cancel the
        # upstream's pending send and return any provisional address hold to
        # the network-wide shared book so a later request can use it.
        hold_key = txn.get("hold_key")
        if hold_key:
            self._cancel(txn.get("_server_send_handle"))
            released = self.books[net.id].release(hold_key)
            txn["hold_key"] = None
            if released.get("ip"):
                txn["released_ip"] = released["ip"]
                if txn.get("alloc") is not None:
                    txn["alloc"]["phase"] = "released"
                if released.get("lease_removed"):
                    self._emit(
                        "addr_release",
                        "warn",
                        f"{net.label} 事务 {txn['id']} 超过 {txn['timeout_ms']}ms 未收到 OFFER，"
                        f"发出 OFFER 前的暂留地址 {released['ip']} 已腾回本网共享地址池，"
                        "可立即分配给后续请求",
                        network=net,
                        txn=txn,
                        upstream=self.upstreams[txn["upstream_id"]],
                    )
                else:
                    self._emit(
                        "addr_release",
                        "info",
                        f"{net.label} 事务 {txn['id']} 超时：本笔暂留已取消；"
                        f"地址 {released['ip']} 是该客户端此前已获 OFFER 的原址，按规则保留到重置",
                        network=net,
                        txn=txn,
                        upstream=self.upstreams[txn["upstream_id"]],
                    )

        self._emit(
            "timeout",
            "warn",
            f"{net.label} 事务 {txn['id']} 超过 {txn['timeout_ms']}ms 未收到 OFFER，"
            "状态结束；此后到达的应答一律丢弃",
            network=net,
            txn=txn,
            upstream=self.upstreams[txn["upstream_id"]],
        )

    def _late_drop(
        self,
        net: NetworkRuntime,
        txn: dict[str, Any] | None,
        reason: str,
        *,
        sender: str,
        offer_ip: str | None = None,
    ) -> None:
        net.stats["late_dropped"] += 1
        state = txn["state"] if txn else "未知"
        since = ""
        if txn and txn.get("completed_ms"):
            since = f"，该事务已{('完成' if state == 'offered' else '超时')} {_now_ms() - txn['completed_ms']}ms"
        detail = f"，OFFER 地址 {offer_ip}" if offer_ip else ""
        self._emit(
            "late_drop",
            "discard",
            f"{net.label} 丢弃迟到应答：{reason}（原事务 {txn['id'] if txn else '未知'}，"
            f"状态 {state}{since}，来源 {sender}）{detail}",
            network=net,
            txn=txn,
        )
        if txn:
            txn["late_discards"] += 1

    # --------------------------------------------------------------- actions
    async def _switch(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        nid = str(payload.get("network") or "")
        uid = str(payload.get("upstream") or "")
        net = self.networks.get(nid)
        if net is None:
            raise ValueError(f"未知网络：{nid!r}")
        upstream = self.upstreams.get(uid)
        if upstream is None:
            raise ValueError(f"未知上游：{uid!r}")
        old = self.upstreams[net.upstream_id]
        if old.id == upstream.id:
            return {"network": nid, "upstream": uid, "changed": False}
        in_flight = sum(
            1
            for txn in self.txns.values()
            if txn["network"] == nid and txn["state"] == "pending"
        )
        net.upstream_id = upstream.id
        note = f"；进行中 {in_flight} 笔仍由 {old.label} 应答" if in_flight else ""
        self._emit(
            "switch",
            "switch",
            f"{net.label} 上游切换：{old.label} → {upstream.label}；新请求立即发往 "
            f"{upstream.endpoint}{note}",
            network=net,
            upstream=upstream,
        )
        return {
            "network": nid,
            "upstream": uid,
            "changed": True,
            "in_flight": in_flight,
        }

    async def _set_delay(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        uid = str(payload.get("upstream") or "")
        server = self.upstreams.get(uid)
        if server is None:
            raise ValueError(f"未知上游：{uid!r}")
        try:
            delay = int(payload.get("delay_ms"))
        except (TypeError, ValueError) as exc:
            raise ValueError("delay_ms 必须是整数") from exc
        if not 0 <= delay <= self.max_delay_ms:
            raise ValueError(f"delay_ms 必须在 0..{self.max_delay_ms}")
        old = server.delay_ms
        server.delay_ms = delay
        self._emit(
            "delay",
            "info",
            f"{server.label} 应答延迟调整：{old}ms → {delay}ms（只影响之后到达服务端的请求）",
            upstream=server,
        )
        return {"upstream": uid, "delay_ms": delay}

    async def _reset(self) -> dict[str, Any]:
        self.epoch += 1
        for handle in list(self._timers):
            handle.cancel()
        self._timers.clear()
        self.txns.clear()
        self.pending.clear()
        self.by_key.clear()
        self.events.clear()
        self._seq = 0
        self._batch_no = 0
        self._txn_no = 0
        for net in self.networks.values():
            net.upstream_id = net.initial_upstream_id
            for key in net.stats:
                net.stats[key] = 0
        for book in self.books.values():
            book.reset()
        for server in self.upstreams.values():
            server.delay_ms = server.initial_delay_ms
            for key in server.stats:
                server.stats[key] = 0
        self._emit("reset", "info", "演练状态已重置：事务、事件、共享占址记录、路由与延迟均恢复初始值")
        return {"ok": True}

    def run_scenario(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run a guided end-to-end demo scenario (driven from the web panel)."""
        from .scenarios import run_scenario

        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        name = str(payload.get("name") or "all")
        return run_scenario(self, name)

    # -------------------------------------------------------------- snapshot
    async def _snapshot(self) -> dict[str, Any]:
        now = _now_ms()
        txns_out = []
        for txn in list(self.txns.values())[-120:][::-1]:
            net = self.networks[txn["network"]]
            out = {
                "id": txn["id"],
                "batch": txn["batch"],
                "network": txn["network"],
                "network_label": txn["network_label"],
                "xid": txn["xid"],
                "xid_hex": txn["xid_hex"],
                "client_id": txn["client_id"],
                "client_id_hex": txn["client_id_hex"],
                "mac": txn["mac"],
                "state": txn["state"],
                "sent_to": {
                    "upstream_id": txn["upstream_id"],
                    "label": txn["upstream_label"],
                    "endpoint": txn["upstream_endpoint"],
                    "server_ip": txn["upstream_server_ip"],
                    "pinned": txn["upstream_id"] != net.upstream_id,
                },
                "route_now": {
                    "upstream_id": net.upstream_id,
                    "label": self.upstreams[net.upstream_id].label,
                },
                "created_ms": txn["created_ms"],
                "deadline_ms": txn["deadline_ms"],
                "remaining_ms": max(0, txn["deadline_ms"] - now)
                if txn["state"] == "pending"
                else 0,
                "timeout_ms": txn["timeout_ms"],
                "latency_ms": txn["latency_ms"],
                "offer": txn["offer"],
                "alloc": txn.get("alloc"),
                "fail_reason": txn.get("fail_reason"),
                "reserved_ip": txn.get("reserved_ip"),
                "released_ip": txn.get("released_ip"),
                "late_discards": txn["late_discards"],
            }
            txns_out.append(out)

        nets_out = []
        for net in self.networks.values():
            received = [
                {
                    "txn": txn["id"],
                    "address": txn["offer"]["yiaddr"],
                    "server": txn["offer"]["upstream_label"],
                    "upstream_id": txn["offer"]["upstream_id"],
                    "at_ms": txn["offered_ms"],
                    "subnet_ok": txn["offer"]["subnet_ok"],
                }
                for txn in self.txns.values()
                if txn["network"] == net.id and txn["offer"]
            ][-20:][::-1]
            nets_out.append(
                {
                    "id": net.id,
                    "label": net.label,
                    "subnet": net.subnet,
                    "subnet_mask": net.subnet_mask,
                    "relay_ip": net.relay_ip,
                    "relay_endpoint": net.relay_endpoint,
                    "client_endpoint": net.client_endpoint,
                    "upstream_id": net.upstream_id,
                    "upstream_label": self.upstreams[net.upstream_id].label,
                    "initial_upstream_id": net.initial_upstream_id,
                    "stats": dict(net.stats),
                    "received": received,
                }
            )

        servers_out = []
        for server in self.upstreams.values():
            servers_out.append(
                {
                    "id": server.id,
                    "label": server.label,
                    "server_ip": server.server_ip,
                    "endpoint": server.endpoint,
                    "delay_ms": server.delay_ms,
                    "initial_delay_ms": server.initial_delay_ms,
                    "scopes": sorted(server.scopes),
                    "stats": dict(server.stats),
                }
            )

        books_out = [self._book_view(net) for net in self.networks.values()]

        events_out = list(reversed(self.events[-200:]))
        return {
            "now_ms": now,
            "networks": nets_out,
            "upstreams": servers_out,
            "address_books": books_out,
            "transactions": txns_out,
            "events": events_out,
            "defaults": {
                "timeout_ms": self.default_timeout_ms,
                "client_id": self.default_client_id,
                "mac": self.default_mac,
                "max_delay_ms": self.max_delay_ms,
                "max_timeout_ms": self.max_timeout_ms,
            },
            "pending": len(self.pending),
            "epoch": self.epoch,
        }

    def _book_view(self, net: NetworkRuntime) -> dict[str, Any]:
        """Serialize the shared address book plus per-upstream pool layout."""
        book = self.books[net.id]
        pool_sets: dict[str, set[str]] = {}
        pools_out: list[dict[str, Any]] = []
        for server in self.upstreams.values():
            scope = server.scopes.get(net.id)
            if scope is None:
                continue
            pool_sets[server.id] = set(scope.pool)
            addresses = []
            for ip in scope.pool:
                rec = book.leases.get(ip)
                addresses.append(
                    {
                        "ip": ip,
                        "occupied": rec is not None,
                        "phase": rec.phase if rec else "free",
                        "owner_client": rec.client_id if rec else None,
                        "owner_cid": rec.cid_hex if rec else None,
                        "owner_txn": rec.txn_id if rec else None,
                        "owner_upstream_id": rec.upstream_id if rec else None,
                        "owner_upstream_label": self.upstreams[rec.upstream_id].label
                        if rec is not None and rec.upstream_id in self.upstreams
                        else None,
                    }
                )
            pools_out.append(
                {
                    "upstream_id": server.id,
                    "label": server.label,
                    "server_ip": server.server_ip,
                    "pool": list(scope.pool),
                    "addresses": addresses,
                    "free": sum(1 for a in addresses if not a["occupied"]),
                    "total": len(addresses),
                }
            )
        intersection: list[str] = []
        if pool_sets:
            intersection = sorted(set.intersection(*pool_sets.values()))  # type: ignore[arg-type]
            shared_set = set(intersection)
            for pool in pools_out:
                for addr in pool["addresses"]:
                    addr["shared"] = addr["ip"] in shared_set

        leases_out = [
            {
                "ip": rec.ip,
                "phase": rec.phase,
                "client_id": rec.client_id,
                "cid_hex": rec.cid_hex,
                "mac": rec.mac,
                "upstream_id": rec.upstream_id,
                "upstream_label": self.upstreams[rec.upstream_id].label
                if rec.upstream_id in self.upstreams
                else rec.upstream_id,
                "txn": rec.txn_id,
                "xid_hex": f"0x{rec.xid:08x}",
                "created_ms": rec.created_ms,
                "offered_ms": rec.offered_ms,
                "shared": rec.ip in intersection,
            }
            for rec in sorted(book.leases.values(), key=lambda r: int(ipaddress.IPv4Address(r.ip)))
        ]
        return {
            "id": net.id,
            "label": net.label,
            "subnet": net.subnet,
            "intersection": intersection,
            "pools": pools_out,
            "leases": leases_out,
            "stats": dict(book.stats),
        }


class ServerProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine, server: ServerRuntime):
        self.engine = engine
        self.server = server

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            msg = dhcp.decode_packet(data)
        except dhcp.DHCPCodecError as exc:
            self.engine._emit(
                "server_drop",
                "warn",
                f"{self.server.label} 收到无法解析的报文：{exc}",
                upstream=self.server,
            )
            return
        self.engine.on_server_datagram(self.server, msg, addr)


class RelayProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine, net: NetworkRuntime):
        self.engine = engine
        self.net = net

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            msg = dhcp.decode_packet(data)
        except dhcp.DHCPCodecError as exc:
            self.engine._emit(
                "relay_drop",
                "warn",
                f"{self.net.label} 中转收到无法解析的报文：{exc}",
                network=self.net,
            )
            return
        if msg.op == dhcp.BOOTREQUEST:
            self.engine.on_client_discover(self.net, msg, addr)
        elif msg.op == dhcp.BOOTREPLY:
            self.engine.on_relay_offer(self.net, data, msg, addr)


class ClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine, net: NetworkRuntime):
        self.engine = engine
        self.net = net

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            msg = dhcp.decode_packet(data)
        except dhcp.DHCPCodecError as exc:
            self.engine._emit(
                "client_drop",
                "warn",
                f"{self.net.label} 终端收到无法解析的报文：{exc}",
                network=self.net,
            )
            return
        self.engine.on_client_offer(self.net, msg, addr)
