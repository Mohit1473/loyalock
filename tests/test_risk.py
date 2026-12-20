"""Tests for Phase 3a: behaviour features, the risk model, its validation gate,
risk alerts (LL-009) and the SOC's Risk and Model card pages."""
import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import risk as risk_cli
import simulate
import soc
from loyalock import config, labctl, risk, validate
from loyalock.security_store import SecurityStore
from tests.test_lab import ANALYST, ANALYST_PW, token

LAB = None          # a lab with 60 days of normal history
MODEL = None        # a model trained and validated on it (one quick validation run)


def setUpModule():
    global LAB, MODEL
    LAB = Path(tempfile.mkdtemp())
    labctl.reset(LAB, members=300)
    store = SecurityStore(LAB)
    count, alerts = simulate.Simulator(store, LAB / config.SHOP_DB_NAME, 60, seed=7).run()
    assert count > 10_000 and alerts == [], (count, alerts)
    MODEL = validate.train_and_validate(risk.training_windows(store), store,
                                        LAB / config.SHOP_DB_NAME, repeats=((21, 11),),
                                        holdout_days=7, per_type=6)


def tearDownModule():
    shutil.rmtree(LAB, ignore_errors=True)


def ev(ts, kind, outcome="success", portal="staff", actor="alice", ip="10.20.1.5", sid="s1",
       target=None, **details):
    return {"ts": ts.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
            "app": "freshcart", "portal": portal, "event_type": kind, "outcome": outcome,
            "mode": "secure", "session_id": sid, "actor": actor, "src_ip": ip,
            "target": None if target is None else str(target), "details": details}


NOON = datetime(2026, 12, 10, 12, 5, tzinfo=risk.TZ)


class TestSimulatedHistory(unittest.TestCase):
    def test_normal_traffic_stays_within_what_the_secure_app_allows(self):
        """The simulator must never produce something secure FreshCart would refuse:
        at most 5 vouchers a request and 10,000 points in any 24 hours."""
        from loyalock.queries import DAILY_POINTS_CAP, MAX_VOUCHERS_PER_REQUEST
        redeems = {}
        for e in SecurityStore(LAB).iter_events():
            if e["event_type"] == "rewards.redeem" and e["details"].get("simulated"):
                self.assertLessEqual(e["details"]["vouchers"], MAX_VOUCHERS_PER_REQUEST)
                redeems.setdefault(e["target"], []).append(
                    (datetime.fromisoformat(e["ts"]), e["details"]["points"]))
        self.assertTrue(redeems)
        for member, rows in redeems.items():
            rows.sort()
            for i, (when, _) in enumerate(rows):
                window = sum(p for t, p in rows[:i + 1] if t > when - timedelta(hours=24))
                self.assertLessEqual(window, DAILY_POINTS_CAP, member)


class TestFeatures(unittest.TestCase):
    def test_counts_per_window(self):
        events = [ev(NOON, "auth.login", "failure", actor="x@example.com", sid=None),
                  ev(NOON, "auth.login", "failure", actor="y@example.com", sid=None),
                  ev(NOON, "auth.login", actor="alice"),
                  ev(NOON, "member.search", term="Smith"),
                  ev(NOON, "member.view", target=4), ev(NOON, "member.view", target=4),
                  ev(NOON, "member.view", target=5),
                  ev(NOON, "member.view", "denied", target=6),
                  ev(NOON, "db.query", "error", error="syntax error"),
                  ev(NOON, "db.query", sql="SELECT 1")]           # successful queries ignored
        [w] = risk.windows(events)
        f = w["features"]
        self.assertEqual((f["failed_logins"], f["accounts_tried"], f["logins"]), (2, 3, 1))
        self.assertEqual((f["searches"], f["profiles_viewed"], f["denials"], f["db_errors"]),
                         (1, 2, 1, 1))
        self.assertEqual(f["peak_per_minute"], 8)
        self.assertEqual(w["events"], 9)

    def test_cashout_after_failures_and_night_actions(self):
        night = NOON.replace(hour=2)
        events = [ev(night, "auth.login", "failure", portal="rewards", actor="m@example.com"),
                  ev(night + timedelta(seconds=30), "auth.login", portal="rewards",
                     actor="m@example.com"),
                  ev(night + timedelta(minutes=1), "rewards.redeem", portal="rewards",
                     actor="m@example.com", target=9, vouchers=4, points=8000)]
        [w] = risk.windows(events)
        f = w["features"]
        self.assertEqual((f["points_redeemed"], f["cashout_after_failures"]), (8000, 8000))
        self.assertEqual(f["night_actions"], 3)

    def test_session_crossing_the_hour_stays_in_one_window(self):
        start = NOON.replace(minute=59)
        events = [ev(start, "auth.login", portal="rewards", sid="new", previous_session="old"),
                  ev(start + timedelta(minutes=2), "rewards.redeem", portal="rewards", sid="new",
                     points=2000, vouchers=1)]
        self.assertEqual(len(risk.windows(events)), 1)

    def test_long_sessions_still_split_by_hour(self):
        events = [ev(NOON, "auth.login"), ev(NOON + timedelta(hours=2), "member.search")]
        self.assertEqual(len(risk.windows(events)), 2)

    def test_signed_in_accounts_exclude_names_only_typed_at_sign_in(self):
        events = [ev(NOON, "auth.login", "failure", actor="t1@example.com", sid=None),
                  dict(ev(NOON, "auth.login", actor="alice"), actor_role="store_manager")]
        [w] = risk.windows(events)
        self.assertEqual(w["actors"], ["alice", "t1@example.com"])
        self.assertEqual(w["signed_in"], ["alice"])

    def test_ignores_other_apps_and_portals(self):
        events = [dict(ev(NOON, "auth.login"), app="soc", portal="soc"),
                  dict(ev(NOON, "lab.mode_change"), app="lab", portal="lab")]
        self.assertEqual(risk.windows(events), [])


class TestModel(unittest.TestCase):
    def window(self, **features):
        base = dict.fromkeys(risk.FEATURE_KEYS, 0)
        base.update(features)
        return {"portal": "staff", "src_ip": "10.20.1.5", "hour": NOON.isoformat(),
                "features": base, "actors": ["alice"], "events": 1}

    def test_passed_its_gate_on_held_out_data(self):
        rep = MODEL.report
        self.assertTrue(MODEL.passed, rep["metrics"])
        self.assertEqual(rep["test_seed"], 11)
        self.assertEqual(rep["tuning"]["seed"], 21)
        self.assertNotEqual(rep["tuning"]["seed"], rep["test_seed"])
        for key in ("recall", "precision", "false_positive_rate", "rules_recall"):
            self.assertTrue(0 <= rep["metrics"][key] <= 1)
        self.assertIn(MODEL.k, risk.K_CHOICES)
        self.assertIn(MODEL.percentile, risk.THRESHOLD_CHOICES)

    def test_normal_window_low_and_bulk_access_high_with_reasons(self):
        quiet, bulk = MODEL.score([self.window(logins=1, accounts_tried=1, searches=3,
                                               peak_per_minute=1),
                                   self.window(logins=1, accounts_tried=1, searches=4,
                                               profiles_viewed=25, peak_per_minute=6)])
        self.assertFalse(quiet["flagged"])
        self.assertLess(quiet["risk"], 40)
        self.assertTrue(bulk["flagged"])
        self.assertGreaterEqual(bulk["risk"], risk.RISK_ALERT)
        self.assertTrue(any("member profiles opened" in r["text"] for r in bulk["reasons"]))
        self.assertTrue(all(r["normal"] for r in bulk["reasons"]))

    def test_risk_is_bounded_and_monotonic(self):
        rows = MODEL.score([self.window(profiles_viewed=n) for n in (0, 5, 20, 200)])
        risks = [r["risk"] for r in rows]
        self.assertEqual(risks, sorted(risks))
        self.assertTrue(all(0 <= r <= 100 for r in risks))

    def test_save_and_load_give_the_same_scores_without_pickle(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = MODEL.save(tmp)
        data = json.loads(path.read_text(encoding="utf-8"))       # plain JSON
        self.assertEqual(data["algorithm"], "kNN distance")
        loaded = risk.load(tmp)
        w = [self.window(profiles_viewed=12, peak_per_minute=4)]
        self.assertAlmostEqual(MODEL.score([dict(w[0])])[0]["raw_score"],
                               loaded.score([dict(w[0])])[0]["raw_score"])
        self.assertEqual((loaded.k, loaded.percentile, loaded.passed),
                         (MODEL.k, MODEL.percentile, MODEL.passed))

    def test_load_rejects_other_versions_and_missing_files(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        self.assertIsNone(risk.load(tmp))
        data = MODEL.to_dict()
        data["version"] = 999
        (tmp / risk.MODEL_FILE).write_text(json.dumps(data), encoding="utf-8")
        self.assertIsNone(risk.load(tmp))

    def test_refuses_to_train_on_too_little_history(self):
        with self.assertRaises(ValueError):
            risk.RiskModel.train([self.window()] * 50)


class TestValidation(unittest.TestCase):
    def test_gate_needs_every_check_and_stability(self):
        rep = MODEL.report
        self.assertEqual(set(rep["gate"]["checks"]), {"recall", "precision",
                                                      "false_positive_rate"})
        self.assertEqual(len(rep["stability"]["runs"]), 1)
        self.assertEqual(rep["gate"]["passed"],
                         all(rep["gate"]["checks"].values()) and rep["gate"]["stable"])

    def test_report_covers_every_incident_type_in_both_forms(self):
        kinds = {(t["kind"], t["subtle"]) for t in MODEL.report["by_type"]}
        self.assertEqual(len(kinds), 2 * len(validate.scenarios.TYPES))
        for t in MODEL.report["by_type"]:
            self.assertLessEqual(max(t["model"], t["rules"]), t["either"])
            self.assertLessEqual(t["either"], t["count"])

    def test_tuning_tries_every_setting(self):
        tried = {(r["k"], r["percentile"]) for r in MODEL.report["tuning"]["results"]}
        self.assertEqual(len(tried), len(risk.K_CHOICES) * len(risk.THRESHOLD_CHOICES))

    def test_scenarios_stay_out_of_the_lab(self):
        before = SecurityStore(LAB).count("1=1", ())
        store = SecurityStore(LAB)
        data = validate.dataset(store, LAB / config.SHOP_DB_NAME, seed=5, holdout_days=2,
                                per_type=3)
        self.assertEqual(SecurityStore(LAB).count("1=1", ()), before)
        ips = {ip for inc in data["incidents"] for ip in inc["ips"]}
        self.assertTrue(all(ip.startswith(("198.18.", "198.19.", "10.20.")) for ip in ips))
        events = [e for inc in data["incidents"] for e in inc["events"]]
        self.assertTrue(all("scenario" in e["details"] for e in events))
        self.assertFalse(any(e["details"].get("simulated") for e in events))


class TestRiskAlertsAndConsole(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for name in (config.SHOP_DB_NAME, config.SECURITY_DB_NAME, config.EVENTS_FILE_NAME):
            shutil.copy(LAB / name, self.dir / name)
        self.store = SecurityStore(self.dir)
        self.soc = soc.create_app(self.dir).test_client()
        risk._last_refresh.clear()

    def sign_in(self):
        page = self.soc.get("/login")
        self.soc.post("/login", data={"username": ANALYST, "password": ANALYST_PW,
                                      "csrf_token": token(page)})

    def bulk_access(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        self.store.log(app="freshcart", portal="staff", event_type="auth.login",
                       outcome="success", mode="secure", actor="alice", session_id="bulk",
                       src_ip="127.0.0.1", details={"reason": "ok"},
                       ts=now.isoformat(timespec="milliseconds"))
        for i in range(12):        # under the bulk-access rule's 15, so only the model sees it
            self.store.log(app="freshcart", portal="staff", event_type="member.view",
                           outcome="success", mode="secure", actor="alice", session_id="bulk",
                           src_ip="127.0.0.1", target=str(30 + i), details={"fields": 8},
                           ts=(now + timedelta(seconds=i)).isoformat(timespec="milliseconds"))

    def ll009(self, src_ip="127.0.0.1"):
        """Risk alerts for the test's own activity. The copied lab's simulated traffic
        can produce its own (a genuine false positive now and then), so filter by source."""
        return [a for a in self.store.alerts()
                if a["rule_id"] == "LL-009" and a["src_ip"] == src_ip]

    def test_passed_model_raises_one_alert_per_window(self):
        MODEL.save(self.dir)
        self.bulk_access()
        self.assertEqual([a["rule_id"] for a in self.store.alerts()
                          if a["src_ip"] == "127.0.0.1"], [])            # rules stayed quiet
        risk.refresh(self.store, self.dir, force=True)
        risk.refresh(self.store, self.dir, force=True)
        [alert] = self.ll009()
        self.assertEqual(alert["src_ip"], "127.0.0.1")
        self.assertGreaterEqual(alert["details"]["risk"], risk.RISK_ALERT)
        self.assertTrue(any("member profiles" in r for r in alert["details"]["reasons"]))

    def test_resolved_risk_alert_stays_resolved(self):
        MODEL.save(self.dir)
        self.bulk_access()
        risk.refresh(self.store, self.dir, force=True)
        [alert] = self.ll009()
        self.store.update_alert(alert["id"], ANALYST, status="resolved")
        risk.refresh(self.store, self.dir, force=True)
        self.assertEqual([a["status"] for a in self.ll009()], ["resolved"])

    def test_failed_model_raises_nothing(self):
        failed = risk.RiskModel(MODEL.rows, MODEL.k, MODEL.percentile,
                                report={**MODEL.report, "gate": {**MODEL.report["gate"],
                                                                 "passed": False}})
        failed.save(self.dir)
        self.bulk_access()
        _, rows = risk.refresh(self.store, self.dir, force=True)
        self.assertTrue(any(r["flagged"] for r in rows))
        self.assertEqual([a for a in self.store.alerts() if a["rule_id"] == "LL-009"], [])

    def test_risk_page_without_a_model_explains_how_to_train(self):
        self.sign_in()
        page = self.soc.get("/risk").get_data(as_text=True)
        self.assertIn("No risk model yet", page)
        self.assertIn("python risk.py --train", page)
        self.assertEqual(self.soc.get("/risk/model").status_code, 200)

    def test_risk_page_and_model_card(self):
        MODEL.save(self.dir)
        self.bulk_access()
        self.sign_in()
        page = self.soc.get("/risk").get_data(as_text=True)
        self.assertIn("Model in use", page)
        self.assertIn("member profiles opened", page)
        self.assertIn("Alert #", page)
        card = self.soc.get("/risk/model").get_data(as_text=True)
        for text in ("Recall", "Precision", "False-positive rate", "Account takeover",
                     "Limitations", "Choosing k", "threshold is not tuned"):
            self.assertIn(text, card)
        alerts = self.soc.get("/alerts").get_data(as_text=True)
        self.assertIn("LL-009", alerts)
        self.assertIn("Unusual behaviour (risk model)", alerts)
        alert_id = self.ll009()[0]["id"]
        detail = self.soc.get(f"/alerts/{alert_id}").get_data(as_text=True)
        self.assertIn("Why it stands out", detail)
        self.assertIn("Behaviour anomaly", detail)

    def test_risk_pages_need_an_analyst(self):
        for path in ("/risk", "/risk/model"):
            self.assertEqual(self.soc.get(path).status_code, 302)


class TestCommandLine(unittest.TestCase):
    def test_train_refuses_without_enough_history(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        labctl.reset(tmp, members=40)
        out = io.StringIO()
        with mock.patch.dict("os.environ", {"LOYALOCK_DATA_DIR": str(tmp)}), redirect_stdout(out):
            self.assertEqual(risk_cli.main(["--train"]), 1)
        self.assertIn("python simulate.py --days 60", out.getvalue())
        self.assertFalse((tmp / risk.MODEL_FILE).exists())

    def test_status_shows_the_saved_model(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for name in (config.SHOP_DB_NAME, config.SECURITY_DB_NAME, config.EVENTS_FILE_NAME):
            shutil.copy(LAB / name, tmp / name)
        MODEL.save(tmp)
        out = io.StringIO()
        with mock.patch.dict("os.environ", {"LOYALOCK_DATA_DIR": str(tmp)}), redirect_stdout(out):
            self.assertEqual(risk_cli.main([]), 0)
        self.assertIn("PASSED the validation gate", out.getvalue())


if __name__ == "__main__":
    unittest.main()
