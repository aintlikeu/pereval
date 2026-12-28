import asyncio
import copy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import dns_shadow as shadow
import pro_dns

ONE, TWO, BASE = "192.0.2.1", "192.0.2.2", "192.0.2.3"


def topology(tier="pro", mirrors=False):
    data = {
        "tier": tier, "domain": "example.test", "probe_sni": "other.test",
        "pools": {"default": {}, "ai": {"fallback": "default"}},
        "workers": [{"ip": ONE, "pools": ["ai"]}, {"ip": TWO, "pools": ["default"]}],
        "proxy_checks": {"ai": "ai.test", "default": "default.test"},
    }
    if tier == "free":
        data["primary"] = BASE
    if mirrors:
        data["mirrors"] = {ONE: "198.51.100.1", TWO: "198.51.100.2"}
    return data


def states(config):
    result = {}
    for spec in shadow.paths(config):
        verdict = shadow.Verdict()
        verdict.check("ok", None, 100, 10)
        result[spec.key] = verdict
    return result


class ShadowTests(unittest.TestCase):
    def test_isolated_http_failure_and_shared_beacon_outage(self):
        v = shadow.Verdict()
        self.assertFalse(v.eligible)
        v.check("ok", None, 50, 0)
        v.fast(False, 1)
        self.assertTrue(v.eligible)
        self.assertEqual(v.state, "SUSPECT")
        self.assertLessEqual(v.due, 3)
        v.check("ok", None, 50, 3)
        for t in (8, 13, 18):
            v.check("http_5", "ok", 50, t)
            self.assertTrue(v.eligible)
        v.fast(True, 19)
        v.check("ok", None, 50, 20)
        self.assertEqual(v.state, "HEALTHY")
        v.tick(20 + shadow.MAX_AGE + 1)
        self.assertFalse(v.eligible)
        self.assertEqual(v.state, "UNKNOWN")
        v.check("tls_error", "ok", 5, 80)
        self.assertFalse(v.eligible)

    def test_confirmed_failure_and_recovery(self):
        v = shadow.Verdict()
        v.check("ok", None, 50, 0)
        v.check("tls_timeout", "tcp_timeout", 3000, 3)
        self.assertTrue(v.eligible)
        v.check("tls_timeout", "tcp_timeout", 3000, 10)
        self.assertEqual(v.state, "DOWN")
        v.check("ok", None, 55, 15)
        self.assertEqual(v.state, "DOWN")
        v.check("ok", None, 55, 20)
        self.assertEqual(v.state, "RECOVERING")
        self.assertFalse(v.eligible)
        v.check("wrong_exit", None, 60, 35)
        self.assertEqual(v.state, "DOWN")
        for t in (40, 45, 50, 60, 75):
            v.check("ok", None, 60, t)
        self.assertTrue(v.eligible)

    def test_mirror_proof_and_fallback_stay_inside_contour(self):
        config = topology(mirrors=True)
        a, b = list(shadow.paths(config))
        live = {"healthy": [a.entry, b.entry], "pools": {"ai": [a.entry], "default": [b.entry]}}
        data = {"nodeIp": a.entry, "tier": "pro", "mode": "proxy", "pereval": True}
        self.assertEqual(shadow.check_body(data, a), "wrong_exit")
        self.assertEqual(shadow.check_body(dict(data, nodeIp=a.exit), a), "ok")
        for invalid in (None, {}, dict(data, tier="free"), dict(data, mode="plain")):
            self.assertEqual(shadow.check_body(invalid, a), "invalid_beacon")
        snapshot = copy.deepcopy(live)
        verdicts = states(config)
        self.assertEqual(shadow.compare(config, live, verdicts)["ai"]["changed_of_256"], 0)
        verdicts[a.key].state = "DOWN"
        result = shadow.compare(config, live, verdicts)
        self.assertEqual(result["ai"]["shadow"], [b.entry])
        self.assertEqual(result["ai"]["changed_of_256"], 256)
        verdicts[b.key].state = "DOWN"
        self.assertEqual(shadow.compare(config, live, verdicts)["ai"]["shadow"], [])
        verdicts[b.key].state = "RECOVERING"
        self.assertEqual(shadow.compare(config, live, verdicts)["ai"]["shadow"], [b.entry])
        self.assertEqual(snapshot, live)

    def test_free_uses_primary_with_zero_workers(self):
        config = topology(tier="free")
        live = {"healthy": [], "pools": {"ai": [BASE], "default": [BASE]}}
        verdicts = states(config)
        for v in verdicts.values():
            v.state = "DOWN"
        row = shadow.compare(config, live, verdicts)["ai"]
        self.assertEqual(row["shadow"], [BASE])
        self.assertEqual(row["shadow_native"], 0)
        self.assertEqual(row["changed_of_256"], 0)

    def test_no_routing_writes_counters_gaps_and_restart(self):
        config = topology(mirrors=True)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            mon = shadow.Monitor(config, 123, path)
            mon.states = states(config)
            args = pro_dns.parse_args(["--no-cp", "--tier", "pro", "--health-out", ""])
            srv = pro_dns.ProDnsServer(args, pro_dns.PolicyMap(config), pro_dns.Policy())
            with patch("healthcheck.probe_http_healthz", return_value=(True, 1, None)), \
                    patch("healthcheck.probe_tls_sni", return_value=(True, 2, None)):
                asyncio.run(srv.health_cycle())
            before = srv.health_snapshot()["pools"]
            self.assertEqual(mon.read_metrics(srv.metrics(), 10), "ok")
            mon.observe(10, 124, "ok")
            srv.counters["queries"] += 5
            m = srv.metrics()
            mon.read_metrics(m, 12)
            mon.observe(12, 126, "ok")
            m["health"]["age_s"] = 20
            self.assertEqual(mon.read_metrics(m, 14), "stale")
            mon.observe(14, 128, "stale")
            mon.observe(16, 130, "no_metrics")
            mon.observe(30, 144, "no_metrics")
            self.assertEqual(mon.totals["compared_s"], 4)
            self.assertEqual(mon.totals["uncompared_s"], 2)
            self.assertEqual(mon.totals["gap_s"], 14)
            self.assertFalse(mon.comparison)
            self.assertEqual(mon.counts["queries"], 5)
            self.assertEqual(srv.health_snapshot()["pools"], before)
            self.assertEqual(srv.quota_tracker.active_by_node(), {})
            mon.save(144)
            resumed = shadow.Monitor(config, 123, path)
            self.assertEqual(resumed.end, 123 + 72 * 3600)
            self.assertEqual(resumed.counts["queries"], 5)
            with patch.object(resumed, "poll", side_effect=AssertionError("expired")):
                asyncio.run(resumed.run())
            self.assertTrue(json.loads(resumed.summary.read_text())["finished"])

    def test_bounded_run_and_automatic_finish(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(shadow, "WINDOW", 1), \
                patch.object(shadow, "confirm", return_value=("ok", None, 1)), \
                patch.object(shadow.Monitor, "poll", return_value="no_metrics"):
            mon = shadow.Monitor(topology(), int(time.time()), Path(tmp))
            asyncio.run(mon.run())
            data = json.loads(mon.summary.read_text())
            self.assertTrue(data["finished"])
            self.assertEqual(data["mode"], "shadow")
            self.assertEqual(data["end"] - data["start"], 1)
            self.assertLess(time.time() - data["end"], 2)
