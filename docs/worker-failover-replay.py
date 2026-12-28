"""Локальная модель отказов по картам из build. Не запускает DNS и не открывает сокеты.

Запуск из корня проекта через PYTHONPATH=src:tests python3 docs/worker-failover-replay.py
"""
import asyncio
from collections import Counter
from contextlib import ExitStack
from ipaddress import IPv4Address, ip_network
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import dnscommon
import dnstestutil
import healthcheck
import pro_dns


def make_server(path):
    tier = "free" if path.name.startswith("free") else "pro"
    args = pro_dns.parse_args([
        "--tier", tier, "--policy-map", str(path), "--no-cp",
        "--policy-cache", "", "--health-out", "", "--answer-ttl", "600" if tier == "free" else "30",
    ])
    return pro_dns.ProDnsServer(args, pro_dns.PolicyMap.load(path), pro_dns.Policy())


async def cycle(server, failed=(), port=None, count=1):
    async def probe(entry, target_port, *args, **kwargs):
        ok = entry not in failed or port not in (None, target_port)
        return ok, 1, None if ok else "timeout"

    with patch.object(healthcheck, "probe_tls_sni", probe), patch.object(healthcheck, "probe_http_healthz", probe):
        for _ in range(count):
            await server.health_cycle()


def sample_domain(server, pool):
    return next(d for d, meta in server.policy_map.domains.items()
                if meta["pool"] == pool and not meta["admin_only"] and not server.policy_map.is_passthrough(d))


def test_client(server):
    ip = "192.0.2.1"
    if server.tier == "free":
        return server.identify_free(ip)
    user = {"mode": "proxy", "user_id": "sample", "is_admin": False, "qps_limit": 100, "disabled_categories": []}
    return pro_dns.Identity("token", "sample", user, ip)


def route(server, pool):
    domain = sample_domain(server, pool)
    query = dnscommon.Question(domain, dnscommon.QTYPE_A, 1, False, 512, False)
    identity = test_client(server)
    action, detail = server.decide(query, identity)
    if action != pro_dns.D_SYNTH_A:
        return action + "/" + str(detail)
    if detail == server.policy_map.primary:
        return "Primary"
    return next(w["name"] for w in server.health_snapshot()["workers"] if w["ip"] == detail)


def profile(server):
    return " ".join(pool + "=" + route(server, pool) for pool in ("ai", "default"))


async def replay(path):
    server = make_server(path)
    entries = {server.entry_ip(w["ip"]) for w in server.workers()}
    params = [server._worker_probe_params(w) for w in server.workers()]
    rounds = max(fail for _, fail, _ in params)
    recovery = max(rise for _, _, rise in params)
    print(path, "старт", profile(server))
    await cycle(server)
    print("  после успешной пробы", profile(server))
    for pool in ("default", "ai"):
        isolated = make_server(path)
        await cycle(isolated)
        lost = {server.entry_ip(w["ip"]) for w in server.workers() if pool in w["pools"]}
        await cycle(isolated, lost, count=rounds)
        print("  потерян пул", pool, profile(isolated))
    for port in (80, 443):
        await cycle(server, entries, port=port, count=rounds)
        print("  ошибки только на", port, profile(server))
        await cycle(server, count=recovery)
        print("  восстановление", profile(server))
        if server.tier == "free":
            print("  отложен возврат в nginx", len(server._nginx_recovery))
    if server.tier == "pro":
        await failure_during_acl(make_server(path), rounds)


async def failure_during_acl(server, rounds):
    # CP подтверждает приём IP уже после того, как выбранный воркер исчез из пула.
    server.cp = object()
    server.tracker.attach_loop()
    server.args.acl_sync_grace = 0
    server.args.acl_sync_timeout = 5
    await cycle(server)
    client = test_client(server)
    key = server._sticky_client_key(client)
    initial = server.pick_worker(key, "ai", preview=True)
    query = dnstestutil.make_query(sample_domain(server, "ai"))
    request = asyncio.create_task(server.resolve(query, client, "dot"))
    await asyncio.wait_for(server.tracker.acl_event.wait(), 1)
    await cycle(server, {initial}, count=rounds)
    server.tracker.mark_acl_flushed(server.tracker.build_payload("test", {}))
    ips = dnstestutil.a_answers(await request)
    print("  сбой при ожидании ACL, выдан исключённый адрес", initial in ips,
          "выдан текущий адрес", ips == [server.pick_worker(key, "ai", preview=True)])


async def distribution(path):
    server = make_server(path)
    await cycle(server)
    ai = [w for w in server.workers() if "ai" in w["pools"]]
    prefixes = Counter(ip_network(w["ip"] + "/24", strict=False) for w in ai)
    biggest = prefixes.most_common(1)[0][0]
    keys = [server.identify_free(str(IPv4Address("10.0.0.1") + i)).key for i in range(10_000)]
    before = [server.pick_worker(key, "ai", preview=True) for key in keys]
    scenarios = [(w["name"], {w["ip"]}) for w in ai]
    scenarios.append((str(biggest), {w["ip"] for w in ai if IPv4Address(w["ip"]) in biggest}))
    for label, lost in scenarios:
        model = make_server(path)
        await cycle(model, lost, count=max(model._worker_probe_params(w)[1] for w in ai))
        after = [model.pick_worker(key, "ai", preview=True) for key in keys]
        moved = sum(a != b for a, b in zip(before, after))
        collateral = sum(a != b and a not in lost for a, b in zip(before, after))
        print("  потеря", label, "сменили адрес", moved, "из них с исправных узлов", collateral)


async def short_tls_response():
    reader = asyncio.StreamReader()
    reader.feed_data(bytes.fromhex("16 03 03 00 01"))
    reader.feed_eof()
    writer = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
    with patch("asyncio.open_connection", new=AsyncMock(return_value=(reader, writer))):
        ok, _, _ = await healthcheck.probe_tls_sni("127.0.0.1", 443, "example.test", 1)
    print("Пять байтов без тела TLS признаны успешной пробой", ok)


async def main():
    free = Path("build/free-policy-map.json")
    with ExitStack() as stack:
        stack.enter_context(patch.object(pro_dns, "log", lambda *_: None))
        stack.enter_context(patch.object(dnscommon.UdpDnsPool, "query", side_effect=AssertionError("upstream")))
        stack.enter_context(patch("asyncio.open_connection", side_effect=AssertionError("network")))
        for path in (free, Path("build/pro-policy-map.json"), Path("build/backup/pro-policy-map.json")):
            await replay(path)
        await distribution(free)
        await short_tls_response()


if __name__ == "__main__":
    asyncio.run(main())
