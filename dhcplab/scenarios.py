"""Guided end-to-end scenarios for the overlapping-pool demo page.

Each scenario drives the real Engine through its thread-safe public API
(real loopback UDP is used by the engine itself) and returns a structured
transcript with checks.  The web panel calls ``POST /api/scenario``; the same
sequences are used by the acceptance tests / live verification script.

Timings are deliberately generous (loopback scheduling + the configured
upstream delays) so the observable end states are deterministic.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from .engine import Engine

# Pools shipped in config/lab.json for LAN1:
#   A (old upstream): 10.0.1.11-10.0.1.12  -> {.11, .12}
#   B (new upstream): 10.0.1.10-10.0.1.11  -> {.10, .11}
#   intersection:     10.0.1.11
SHARED_IP = "10.0.1.11"
A_ONLY_IP = "10.0.1.12"
B_ONLY_IP = "10.0.1.10"


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _txn_by_client(snapshot: dict[str, Any], client_id: str) -> dict[str, Any] | None:
    for txn in snapshot["transactions"]:
        if txn["client_id"] == client_id:
            return txn
    return None


def _book(snapshot: dict[str, Any], net_id: str = "LAN1") -> dict[str, Any]:
    return next(b for b in snapshot["address_books"] if b["id"] == net_id)


def _check(checks: list[dict[str, Any]], name: str, ok: bool, detail: str) -> bool:
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    return bool(ok)


def _contention(engine: Engine) -> dict[str, Any]:
    """Two requests fight for the last free address of A's LAN1 pool."""
    steps: list[str] = []
    checks: list[dict[str, Any]] = []
    engine.reset()
    steps.append("重置演练：共享占址记录清空，LAN1 路由恢复为旧上游 A")
    engine.set_delay({"upstream": "A", "delay_ms": 250})
    engine.set_delay({"upstream": "B", "delay_ms": 250})

    seed = engine.submit_request(
        {"client_id": "scn-seed", "mac": "02:00:00:00:00:0a", "networks": ["LAN1"]}
    )
    _sleep(0.9)
    snap = engine.snapshot()
    seed_txn = _txn_by_client(snap, "scn-seed")
    seed_ip = (seed_txn or {}).get("offer", {}).get("yiaddr") if seed_txn else None
    _check(
        checks,
        "预置客户端先占用交集地址 10.0.1.11",
        seed_txn is not None and seed_txn["state"] == "offered" and seed_ip == SHARED_IP,
        f"seed={seed['txns'][0]} 状态={seed_txn and seed_txn['state']} 地址={seed_ip}",
    )
    steps.append(f"预置客户端 scn-seed 经 A 获得 {seed_ip}（A 池剩余最后一个地址 {A_ONLY_IP}）")

    engine.set_delay({"upstream": "A", "delay_ms": 1500})
    # Two clients arrive back-to-back while A has exactly one address left.
    # Give them a client timeout longer than the 1500ms upstream delay so the
    # winning OFFER can land before the transaction timer expires.
    first = engine.submit_request(
        {
            "client_id": "scn-contend-jia",
            "mac": "02:00:00:00:00:02",
            "networks": ["LAN1"],
            "timeout_ms": 5000,
        }
    )
    second = engine.submit_request(
        {
            "client_id": "scn-contend-yi",
            "mac": "02:00:00:00:00:03",
            "networks": ["LAN1"],
            "timeout_ms": 5000,
        }
    )
    _sleep(0.6)
    mid = engine.snapshot()
    jia_mid = _txn_by_client(mid, "scn-contend-jia")
    yi_mid = _txn_by_client(mid, "scn-contend-yi")
    _check(
        checks,
        "先到的甲暂留最后一个地址 10.0.1.12",
        jia_mid is not None and (jia_mid.get("alloc") or {}).get("ip") == A_ONLY_IP,
        f"甲 alloc={jia_mid and jia_mid.get('alloc')}",
    )
    _check(
        checks,
        "后到的乙立即被标记池满未获配",
        yi_mid is not None and yi_mid["state"] == "no_address",
        f"乙状态={yi_mid and yi_mid['state']} 原因={yi_mid and yi_mid.get('fail_reason')}",
    )
    steps.append("甲、乙两笔 DISCOVER 几乎同时到达 A：甲暂留 10.0.1.12，乙在共享记录下无址可分")

    _sleep(1.6)  # let 甲's 1500ms delayed OFFER land
    snap = engine.snapshot()
    jia = _txn_by_client(snap, "scn-contend-jia")
    yi = _txn_by_client(snap, "scn-contend-yi")
    book = _book(snap)
    lease_ips = {l["ip"]: l for l in book["leases"]}
    _check(
        checks,
        "甲最终收到 OFFER：10.0.1.12（来自 A）",
        jia is not None
        and jia["state"] == "offered"
        and jia["offer"]["yiaddr"] == A_ONLY_IP
        and jia["offer"]["upstream_id"] == "A",
        f"甲状态={jia and jia['state']} 地址={jia and jia['offer'] and jia['offer']['yiaddr']}",
    )
    _check(
        checks,
        "乙终态为池满未获配且无 OFFER",
        yi is not None and yi["state"] == "no_address" and yi.get("offer") is None,
        f"乙状态={yi and yi['state']}，fail_reason={yi and yi.get('fail_reason')}",
    )
    _check(
        checks,
        "共享记录中 .11/.12 各只有一个属主，乙未留下占用",
        set(lease_ips) == {SHARED_IP, A_ONLY_IP}
        and lease_ips[SHARED_IP]["client_id"] == "scn-seed"
        and lease_ips[A_ONLY_IP]["client_id"] == "scn-contend-jia",
        f"leases={[(l['ip'], l['client_id'], l['phase']) for l in book['leases']]}",
    )
    steps.append(
        f"结果：甲 {jia['id']} 拿到 {A_ONLY_IP}；乙 {yi['id']} 因池满未获配；"
        "事务表与地址池面板均已标明"
    )
    return {
        "name": "contention",
        "title": "两笔请求争最后一个地址",
        "steps": steps,
        "checks": checks,
        "txn_ids": {"seed": seed["txns"][0], "jia": first["txns"][0], "yi": second["txns"][0]},
    }


def _roam(engine: Engine) -> dict[str, Any]:
    """Same client moves A -> B; the shared intersection address is reused."""
    steps: list[str] = []
    checks: list[dict[str, Any]] = []
    engine.reset()
    engine.set_delay({"upstream": "A", "delay_ms": 150})
    engine.set_delay({"upstream": "B", "delay_ms": 150})

    first = engine.submit_request(
        {"client_id": "scn-roam", "mac": "02:00:00:00:00:10", "networks": ["LAN1"]}
    )
    _sleep(0.8)
    snap = engine.snapshot()
    roam_a = _txn_by_client(snap, "scn-roam")
    ip_a = (roam_a or {}).get("offer", {}).get("yiaddr") if roam_a else None
    _check(
        checks,
        "切换前：roam 经旧上游 A 拿到交集地址 10.0.1.11",
        roam_a is not None
        and roam_a["state"] == "offered"
        and ip_a == SHARED_IP
        and roam_a["offer"]["upstream_id"] == "A",
        f"首次：txn={first['txns'][0]} 地址={ip_a} 上游={roam_a and roam_a['offer']['upstream_id']}",
    )
    steps.append(f"roam 经 A 获 {SHARED_IP}（A 池首址，恰在 A/B 交集内），共享记录记为该客户端原址")

    switched = engine.switch_route({"network": "LAN1", "upstream": "B"})
    _check(checks, "LAN1 路由已切换到 B", switched.get("changed") is True, str(switched))
    steps.append("LAN1 上游切换 A → B：新请求立即发往 B，已转发的旧请求仍由 A 处理")

    second = engine.submit_request(
        {"client_id": "scn-roam", "mac": "02:00:00:00:00:10", "networks": ["LAN1"]}
    )
    _sleep(0.8)
    snap = engine.snapshot()
    roam_b = _txn_by_client(snap, "scn-roam")
    # There are two roam txns; snapshot lists newest first, so find the B one.
    roam_b_txns = [t for t in snap["transactions"] if t["client_id"] == "scn-roam"]
    roam_b_new = roam_b_txns[0] if roam_b_txns else None
    ip_b = (roam_b_new or {}).get("offer", {}).get("yiaddr") if roam_b_new else None
    reused = bool(((roam_b_new or {}).get("alloc") or {}).get("reused"))
    _check(
        checks,
        "切换后：同一客户端经 B 沿用同一地址 10.0.1.11",
        roam_b_new is not None
        and roam_b_new["state"] == "offered"
        and ip_b == SHARED_IP
        and roam_b_new["offer"]["upstream_id"] == "B"
        and reused,
        f"第二次：txn={second['txns'][0]} 地址={ip_b} 上游={roam_b_new and roam_b_new['offer']['upstream_id']} "
        f"alloc={roam_b_new and roam_b_new.get('alloc')}",
    )
    steps.append(f"roam 新请求到达 B：B 池含 {SHARED_IP} 且共享记录显示它属于本客户端，沿用原址")

    intruder = engine.submit_request(
        {"client_id": "scn-intruder", "mac": "02:00:00:00:00:11", "networks": ["LAN1"]}
    )
    _sleep(0.8)
    snap = engine.snapshot()
    other = _txn_by_client(snap, "scn-intruder")
    ip_other = (other or {}).get("offer", {}).get("yiaddr") if other else None
    book = _book(snap)
    owners = {l["ip"]: l["client_id"] for l in book["leases"]}
    _check(
        checks,
        "另一个客户端经 B 不会拿到已被 roam 占用的 .11，而是得到 B 独有的 .10",
        other is not None
        and other["state"] == "offered"
        and ip_other == B_ONLY_IP
        and other["offer"]["upstream_id"] == "B",
        f"intruder 地址={ip_other}；共享属主={owners}",
    )
    _check(
        checks,
        "交集地址 .11 全记录只有一个属主（roam），未因换端重复发放",
        owners.get(SHARED_IP) == "scn-roam" and owners.get(B_ONLY_IP) == "scn-intruder",
        f"owners={owners}",
    )
    steps.append(
        f"对照客户端 scn-intruder 经 B 获 {ip_other}；{SHARED_IP} 仍只属于 roam，"
        "证明交集池 + 共用占址记录防止换机重复发址"
    )
    return {
        "name": "roam",
        "title": "切换后跨端沿用原址",
        "steps": steps,
        "checks": checks,
        "txn_ids": {"roam_a": first["txns"][0], "roam_b": second["txns"][0], "intruder": intruder["txns"][0]},
    }


def _timeout(engine: Engine) -> dict[str, Any]:
    """A request times out before the delayed OFFER; its hold is returned."""
    steps: list[str] = []
    checks: list[dict[str, Any]] = []
    engine.reset()
    engine.set_delay({"upstream": "A", "delay_ms": 1200})
    engine.set_delay({"upstream": "B", "delay_ms": 250})

    victim = engine.submit_request(
        {
            "client_id": "scn-timeout",
            "mac": "02:00:00:00:00:20",
            "networks": ["LAN1"],
            "timeout_ms": 350,
        }
    )
    _sleep(0.9)  # 350ms timeout fires well before A's 1200ms OFFER timer
    snap = engine.snapshot()
    victim_txn = _txn_by_client(snap, "scn-timeout")
    book = _book(snap)
    victim_ip = (victim_txn or {}).get("reserved_ip")
    _check(
        checks,
        "超时事务终态为 timeout，且记录了被腾回的暂留地址 .11",
        victim_txn is not None
        and victim_txn["state"] == "timeout"
        and victim_txn.get("released_ip") == SHARED_IP
        and victim_ip == SHARED_IP,
        f"victim={victim['txns'][0]} 状态={victim_txn and victim_txn['state']} "
        f"released={victim_txn and victim_txn.get('released_ip')}",
    )
    _check(
        checks,
        "超时后共享记录中不再有该笔的暂留占用（.11 已回到池中）",
        all(l["ip"] != SHARED_IP for l in book["leases"])
        and book["stats"]["released"] >= 1,
        f"leases={[(l['ip'], l['phase']) for l in book['leases']]} book_stats={book['stats']}",
    )
    release_events = [e for e in snap["events"] if e["kind"] == "addr_release"]
    _check(checks, "事件流记录了地址腾回", len(release_events) >= 1, f"addr_release 事件 {len(release_events)} 条")
    steps.append(
        f"scn-timeout 的 DISCOVER 到达 A 后暂留 {SHARED_IP}；350ms 超时先于 1200ms 延迟，"
        "事务结束、服务端发送句柄取消、暂留地址腾回共享池"
    )

    # A later request explicitly asks for the returned address (option 50).
    engine.set_delay({"upstream": "A", "delay_ms": 200})
    survivor = engine.submit_request(
        {
            "client_id": "scn-reborn",
            "mac": "02:00:00:00:00:21",
            "networks": ["LAN1"],
            "requested_ip": SHARED_IP,
            "timeout_ms": 2000,
        }
    )
    _sleep(0.8)
    snap = engine.snapshot()
    reborn = _txn_by_client(snap, "scn-reborn")
    book = _book(snap)
    lease_11 = next((l for l in book["leases"] if l["ip"] == SHARED_IP), None)
    _check(
        checks,
        "腾回的 .11 可被后续请求重新分配并发出 OFFER",
        reborn is not None
        and reborn["state"] == "offered"
        and reborn["offer"]["yiaddr"] == SHARED_IP
        and lease_11 is not None
        and lease_11["client_id"] == "scn-reborn"
        and lease_11["phase"] == "offered",
        f"reborn 状态={reborn and reborn['state']} 地址={reborn and reborn['offer'] and reborn['offer']['yiaddr']} "
        f"lease={lease_11}",
    )
    # The aborted 1200ms send must not produce a late OFFER / late discard.
    _sleep(0.8)  # pass the original 1200ms timer window
    snap = engine.snapshot()
    victim_after = _txn_by_client(snap, "scn-timeout")
    _check(
        checks,
        "被取消的延迟发送未产生迟到 OFFER（该笔迟丢计数为 0）",
        victim_after is not None and victim_after["late_discards"] == 0 and victim_after.get("offer") is None,
        f"victim late_discards={victim_after and victim_after['late_discards']}",
    )
    steps.append(f"后续 scn-reborn 按 option 50 请求 {SHARED_IP} 并成功获配，证明腾回地址可再分配")
    return {
        "name": "timeout",
        "title": "OFFER 前超时：暂留地址腾回",
        "steps": steps,
        "checks": checks,
        "txn_ids": {"victim": victim["txns"][0], "reborn": survivor["txns"][0]},
    }


_SCENARIOS: dict[str, Callable[[Engine], dict[str, Any]]] = {
    "contention": _contention,
    "roam": _roam,
    "timeout": _timeout,
}


def run_scenario(engine: Engine, name: str) -> dict[str, Any]:
    if name == "all":
        reports = [fn(engine) for fn in _SCENARIOS.values()]
        for report in reports:
            report["ok"] = all(c["ok"] for c in report["checks"])
        return {
            "name": "all",
            "title": "全部场景",
            "reports": reports,
            "checks": [c for report in reports for c in report["checks"]],
            "ok": all(report["ok"] for report in reports),
        }
    fn = _SCENARIOS.get(name)
    if fn is None:
        raise ValueError(f"未知场景：{name!r}（可选 {', '.join(_SCENARIOS)} 或 all）")
    report = fn(engine)
    report["ok"] = all(c["ok"] for c in report["checks"])
    return report
