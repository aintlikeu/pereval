#!/usr/bin/env python3
"""Read-only comparison of DNS health and end-to-end relay probes for a fixed 72 h window."""
import argparse
import asyncio
from collections import Counter
from dataclasses import dataclass
import http.client
import json
from pathlib import Path
import socket
import ssl
import sys
import time

sys.path.append("/usr/local/lib/pereval")
import dnscommon
import poolrouting

WINDOW = 72 * 3600
POLL = 2
FAST_MAX_AGE = 15
CHECK = 30
MAX_AGE = 45
STABLE = 30
SAMPLES = 256


@dataclass(frozen=True)
class PathSpec:
    entry: str
    exit: str
    pool: str
    host: str
    tier: str
    sni: str

    @property
    def key(self):
        return self.entry + "/" + self.pool


def paths(config):
    mirrors = config.get("mirrors", {})
    for node in config["workers"]:
        ip = node["ip"]
        entry = mirrors[ip] if mirrors else ip
        for pool in node["pools"]:
            yield PathSpec(entry, ip, pool, config["proxy_checks"][pool],
                           config["tier"], config["probe_sni"])


def check_body(data, spec):
    if (not isinstance(data, dict) or data.get("pereval") is not True
            or data.get("mode") != "proxy" or data.get("tier") != spec.tier):
        return "invalid_beacon"
    return "ok" if data.get("nodeIp") == spec.exit else "wrong_exit"


def exchange(spec, context, *, control=False):
    """Connect to the configured entry only. Never follow redirects or use a client token."""
    host = spec.sni if control else spec.host
    stage = "tcp"
    try:
        with socket.create_connection((spec.entry, 443), timeout=4) as raw:
            stage = "tls"
            with context.wrap_socket(raw, server_hostname=host) as stream:
                if control:
                    return "ok"
                stage = "http"
                stream.sendall(("GET /ping HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
                                "Accept: application/json\r\nCache-Control: no-cache\r\n\r\n"
                                % host).encode("ascii"))
                with http.client.HTTPResponse(stream) as response:
                    response.begin()
                    if response.status != 200:
                        return "http_%d" % (response.status // 100)
                    body = response.read(4097)
                    if len(body) > 4096:
                        return "oversize"
                    stage = "beacon"
                    return check_body(json.loads(body), spec)
    except ssl.SSLCertVerificationError:
        return "certificate"
    except (TimeoutError, socket.timeout):
        return stage + "_timeout"
    except (OSError, ValueError, http.client.HTTPException):
        return stage + "_error"


async def confirm(spec, context):
    started = time.monotonic()
    stage = await asyncio.to_thread(exchange, spec, context)
    ms = round(1000 * (time.monotonic() - started))
    # A shared CP outage must not by itself evict every exit. Check the existing
    # non-CP SNI via a *verified* TLS handshake on a separate connection.
    control = None
    if stage not in ("ok", "wrong_exit"):
        control = await asyncio.to_thread(exchange, spec, context, control=True)
    return stage, control, ms


@dataclass
class Verdict:
    state: str = "INIT"
    good: int = 0
    bad: int = 0
    last_proof: float = None
    recovery: float = None
    fast_ok: bool = None
    due: float = 0
    stage: str = "pending"
    control: str = None
    latency_ms: int = None

    def fast(self, healthy, now):
        if not healthy and self.fast_ok is not False:
            self.due = min(self.due, now + 1)
            if self.state == "HEALTHY":
                self.state = "SUSPECT"
        self.fast_ok = healthy

    def check(self, stage, control, latency, now):
        self.stage, self.control, self.latency_ms = stage, control, latency
        if stage == "ok":
            self.last_proof = now
            self.bad = 0
            self.good += 1
            if self.state == "DOWN" and self.good >= 2:
                self.state, self.recovery = "RECOVERING", now
            elif self.state not in ("DOWN", "RECOVERING"):
                self.state = "SUSPECT" if self.fast_ok is False else "HEALTHY"
        else:
            self.good = 0
            if control == "ok" and stage != "wrong_exit":
                self.bad = 0
                # May preserve a previously verified path, never admit an unverified one.
                if self.state in ("HEALTHY", "SUSPECT") and self.last_proof is not None:
                    self.last_proof = now
            else:
                self.bad += 1
            if self.bad >= 2 or self.state in ("DOWN", "RECOVERING"):
                self.state, self.recovery = "DOWN", None
            else:
                self.state = "SUSPECT"
        self.tick(now)
        delay = CHECK if self.state == "HEALTHY" else (2 if self.bad == 1 else 5)
        self.due = now + delay

    def tick(self, now):
        if self.last_proof is not None and now - self.last_proof > MAX_AGE:
            self.last_proof = None
            if self.state not in ("DOWN", "INIT"):
                self.state = "UNKNOWN"
                self.recovery = None
        if self.state == "RECOVERING" and now - self.recovery >= STABLE:
            self.state = "SUSPECT" if self.fast_ok is False else "HEALTHY"
            self.recovery = None

    @property
    def eligible(self):
        return self.last_proof is not None and self.state in ("HEALTHY", "SUSPECT")


def selection(config, states):
    """Candidate sets only. No access to live stickiness, quotas, routes or nginx."""
    by_pool = {name: [] for name in config["pools"]}
    recovering = {name: [] for name in by_pool}
    for spec in paths(config):
        verdict = states[spec.key]
        if verdict.eligible:
            by_pool[spec.pool].append(spec.exit)
        elif verdict.state == "RECOVERING":
            recovering[spec.pool].append(spec.exit)
    for pool in by_pool:
        if not by_pool[pool]:
            by_pool[pool] = recovering[pool][:1]
    if config["tier"] == "free":
        primary = config["primary"]
        if config.get("include_primary_in_dns") or not any(by_pool.values()):
            for ips in by_pool.values():
                ips.append(primary)
        last = [primary]
    else:
        last = list(dict.fromkeys(ip for ips in by_pool.values() for ip in ips))
    return by_pool, last


def compare(config, live, states):
    """Use the same unpinned HRW cohort on both sides, keyed on exits even for mirrors."""
    pools = config["pools"]
    mirrors = config.get("mirrors") or {}
    exits = {entry: ip for ip, entry in mirrors.items()}
    active = {pool: [exits.get(ip, ip) for ip in ips] for pool, ips in live["pools"].items()}
    fallback = ([config["primary"]] if config["tier"] == "free"
                else [exits.get(ip, ip) for ip in live["healthy"]])
    proposed, reserve = selection(config, states)
    weights = {w["ip"]: w.get("weight", 1) for w in config["workers"]}

    def candidates(pool, table, last):
        tiers = poolrouting.iter_pool_candidate_tiers(pool, pools, table, last)
        return tiers[0] if tiers else (pool, [])

    def pick(tier, key):
        pool, ips = tier
        ordered = poolrouting.rendezvous_order(pool + "\x00" + key, ips, weights)
        return ordered[0] if ordered else None

    result = {}
    for pool in pools:
        old = candidates(pool, active, fallback)
        new = candidates(pool, proposed, reserve)
        changed = 0
        if old[0] != new[0] or set(old[1]) != set(new[1]):
            changed = sum(pick(old, str(i)) != pick(new, str(i)) for i in range(SAMPLES))
        result[pool] = {
            "live": sorted(mirrors.get(ip, ip) for ip in old[1]),
            "shadow": sorted(mirrors.get(ip, ip) for ip in new[1]),
            "live_native": len(set(active[pool]) - {config.get("primary")}),
            "shadow_native": len(set(proposed[pool]) - {config.get("primary")}),
            "changed_of_256": changed,
        }
    return result


def counters(metrics):
    out = {"queries": metrics["queries_total"]}
    for group in ("by_decision", "servfail_reasons"):
        for key, value in metrics[group].items():
            out[group + "." + key] = value
    for key in ("waits", "timeouts", "rechecks", "answer_changes", "wait_ms_total"):
        out["acl." + key] = metrics["acl"][key]
    for key in ("cycles", "errors", "nginx_reloads", "nginx_reload_errors"):
        out["health." + key] = metrics["health"][key]
    for ip, row in metrics["health"]["probes"].items():
        for key in ("http_errors", "tls_errors", "down", "up", "answers"):
            out[ip + "." + key] = row[key]
    return out


class Monitor:
    def __init__(self, config, start, directory):
        self.config = config
        self.specs = list(paths(config))
        self.start = start
        self.end = start + WINDOW
        self.directory = directory
        self.summary = directory / "summary.json"
        previous = json.loads(self.summary.read_text()) if self.summary.exists() else {}
        if previous and previous["start"] != start:
            raise ValueError("use a new state directory for each window")
        self.totals = Counter(previous.get("totals", {}))
        self.counts = Counter(previous.get("dns_delta", {}))
        self.results = {s.key: Counter(previous.get("checks", {}).get(s.key, {})) for s in self.specs}
        self.totals["starts"] += 1
        self.context = ssl.create_default_context()
        self.states = {s.key: Verdict() for s in self.specs}
        self.running = {}
        self.last = self.live = self.previous_state = None
        self.last_observation = previous.get("last_dns", {})
        self.dns_status = "waiting"
        self.last_tick = None
        self.last_write = self.last_history = 0
        self.comparison = {}

    def record(self, filename, data):
        with (self.directory / filename).open("a", encoding="utf-8") as file:
            file.write(json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n")

    def read_metrics(self, metrics, now):
        health = metrics["health"]
        actual = {ip: row["exit"] for ip, row in health["probes"].items()}
        if (actual != {s.entry: s.exit for s in self.specs}
                or metrics["tier"] != self.config["tier"]
                or set(metrics["workers"]["pools"]) != set(self.config["pools"])):
            return "map_mismatch"
        up = set(metrics["workers"]["healthy"])
        for pool, members in metrics["workers"]["pools"].items():
            expected = {s.entry for s in self.specs if s.pool == pool and s.entry in up}
            if self.config["tier"] == "free" and (not up or self.config.get("include_primary_in_dns")):
                expected.add(self.config["primary"])
            if set(members) != expected:
                return "map_mismatch"
        if health["age_s"] is None or health["age_s"] > FAST_MAX_AGE:
            return "stale"
        new = counters(metrics)
        if self.last is not None:
            restarted = self.last[0] != metrics["started_at"]
            if restarted:
                self.totals["dns_restarts"] += 1
            for key, value in new.items():
                self.counts[key] += value if restarted else max(0, value - self.last[1].get(key, value))
        self.last = (metrics["started_at"], new)
        self.live = metrics["workers"]
        self.last_observation = {
            "ts": int(time.time()), "health_age_s": health["age_s"], "cycle_ms": health["duration_ms"],
            "policy_age_s": metrics["policy"]["last_ok_age_s"],
            "activity_age_s": metrics["acl"]["last_post_ok_age_s"],
            "acl_wait_ms_max": metrics["acl"]["wait_ms_max"],
            "qps": metrics["qps_1m"], "probes": health["probes"],
        }
        for spec in self.specs:
            sample = health["probes"][spec.entry]
            self.states[spec.key].fast(bool(sample["http_ok"] and sample["tls_ok"]), now)
        return "ok"

    async def poll(self):
        port = 8053 if self.config["tier"] == "free" else 8057
        try:
            response = await dnscommon.http_request("http://127.0.0.1:%d/metrics.json" % port,
                                                    timeout=1, max_body=256 * 1024)
            if response.status != 200:
                return "http_error"
            return self.read_metrics(json.loads(response.body), time.monotonic())
        except (OSError, ValueError, KeyError, TypeError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            return "no_metrics"

    def schedule(self, now):
        for spec in self.specs:
            key = spec.key
            verdict = self.states[key]
            task = self.running.get(key)
            if task is not None and task.done():
                del self.running[key]
                try:
                    result = task.result()
                except Exception:
                    # An internal exception or a stalled executor isn't evidence of an exit outage.
                    self.totals["observer_errors"] += 1
                    verdict.due = now + 5
                else:
                    verdict.check(*result, now)
                    stage, control, _ = result
                    self.results[key][stage] += 1
                    if control:
                        self.results[key]["control_" + control] += 1
            verdict.tick(now)
            if key not in self.running and now >= verdict.due:
                self.running[key] = asyncio.create_task(
                    asyncio.wait_for(confirm(spec, self.context), timeout=18))

    def observe(self, now, wall, status):
        # Attribute each interval to the preceding observation. Gaps don't count as outages.
        if self.last_tick is not None:
            elapsed = max(0, now - self.last_tick)
            if elapsed > POLL * 3:
                self.totals["gap_s"] += elapsed
            elif self.comparison:
                self.totals["compared_s"] += elapsed
                for pool, row in self.comparison.items():
                    for field in ("live", "shadow"):
                        if not row[field]:
                            self.totals[pool + "." + field + "_empty_s"] += elapsed
                        if not row[field + "_native"]:
                            self.totals[pool + "." + field + "_native_empty_s"] += elapsed
                    if row["changed_of_256"]:
                        self.totals[pool + ".different_s"] += elapsed
                        self.totals[pool + ".changed_key_s"] += elapsed * row["changed_of_256"]
            else:
                self.totals["uncompared_s"] += elapsed
        self.last_tick, self.dns_status = now, status
        ready = all(v.state not in ("INIT", "UNKNOWN") and
                    (v.last_proof is not None or v.state == "DOWN") for v in self.states.values())
        self.comparison = compare(self.config, self.live, self.states) if status == "ok" and ready else {}
        current = {
            "dns": status,
            "live_down": sorted(self.live["down"]) if status == "ok" else None,
            "shadow": {k: v.state for k, v in self.states.items()},
        }
        if current == self.previous_state:
            return False
        self.record("events.jsonl", {"ts": round(wall, 3), **current, "comparison": self.comparison,
                    "stages": {k: v.stage for k, v in self.states.items()}})
        self.previous_state = current
        return True

    def save(self, wall, finished=False):
        data = {
            "start": self.start, "end": self.end, "updated": round(wall, 3), "finished": finished,
            "mode": "shadow", "domain": self.config["domain"], "dns_status": self.dns_status,
            "totals": {k: round(v, 3) for k, v in self.totals.items()},
            "dns_delta": dict(self.counts), "checks": self.results,
            "comparison": self.comparison, "last_dns": self.last_observation,
            "paths": {s.key: {"state": self.states[s.key].state, "exit": s.exit,
                              "stage": self.states[s.key].stage, "control": self.states[s.key].control,
                              "latency_ms": self.states[s.key].latency_ms} for s in self.specs},
        }
        tmp = self.summary.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n")
        tmp.replace(self.summary)
        self.last_write = wall
        if finished or wall - self.last_history >= 60:
            self.record("minutes.jsonl", data)
            self.last_history = wall

    async def run(self):
        if time.time() >= self.end:
            if not self.summary.exists() or not json.loads(self.summary.read_text())["finished"]:
                self.save(time.time(), finished=True)
            return
        await asyncio.sleep(max(0, self.start - time.time()))
        mono = time.monotonic()
        stop = mono + max(0, self.end - time.time())
        for i, spec in enumerate(self.specs):
            self.states[spec.key].due = mono + i * 0.4
        try:
            while time.time() < self.end and time.monotonic() < stop:
                tick = time.monotonic()
                status = await self.poll()
                now, wall = time.monotonic(), time.time()
                if now >= stop or wall >= self.end:
                    break
                self.schedule(now)
                changed = self.observe(now, wall, status)
                if changed or wall - self.last_write >= 10:
                    self.save(wall)
                await asyncio.sleep(max(0, min(stop, tick + POLL) - time.monotonic()))
        finally:
            for task in self.running.values():
                task.cancel()
            await asyncio.gather(*self.running.values(), return_exceptions=True)
        self.save(time.time(), finished=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", type=int, required=True, help="fixed UTC Unix time, never extended on restart")
    parser.add_argument("--policy-map", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    args = parser.parse_args()
    directory = args.state_dir / str(args.start)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    config = json.loads(args.policy_map.read_text())
    if config["tier"] not in ("free", "pro") or not config["workers"]:
        parser.error("only Free and Pro worker maps are supported")
    asyncio.run(Monitor(config, args.start, directory).run())


if __name__ == "__main__":
    main()
