"""Tests for Phase 2: detection rules, trap records, alert triage and the simulator."""
import os
import re
import unittest

import simulate
from loyalock import config
from loyalock.detections import RULES, SQLI_PATTERN
from loyalock.security_store import SecurityStore
from tests import test_lab as base
from tests.test_lab import ANALYST, CHECKOUT, CHECKOUT_PW, MANAGER, token


def setUpModule():
    base.setUpModule()


def tearDownModule():
    base.tearDownModule()


class Detection(base.Lab):
    def alerts(self, rule_id=None):
        rows = self.store.alerts()
        return [a for a in rows if rule_id is None or a["rule_id"] == rule_id]

    def canaries(self):
        return self.store.get_json("canary_members")

    def honey(self):
        return self.store.get_json("honey_accounts")


class TestTrapRecords(Detection):
    def test_traps_are_recorded_and_look_ordinary(self):
        canaries, honey = self.canaries(), self.honey()
        self.assertEqual(len(canaries), 3)
        self.assertEqual(len(honey), 2)
        rows = self.shop(f"SELECT has_app, email FROM members WHERE id IN "
                         f"({','.join('?' * len(canaries))})", canaries)
        self.assertTrue(all(has_app == 0 and e.endswith("@example.com") for has_app, e in rows))
        for email in honey:
            self.assertEqual(self.shop("SELECT has_app FROM members WHERE email=?",
                                       (email,))[0][0], 1)

    def test_traps_live_only_in_security_store(self):
        tables = {r[0] for r in self.shop("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertFalse({"canary", "honey", "traps"} & tables)


class TestRules(Detection):
    def test_every_rule_has_mitre_mapping(self):
        self.assertEqual(len(RULES), 9)
        for rule in RULES.values():
            if rule.kind == "model":                   # LL-009: behaviour anomaly, no technique
                self.assertEqual(rule.mitre_url, None)
                continue
            self.assertRegex(rule.mitre, r"^T\d{4}(\.\d{3})?$")
            self.assertTrue(rule.mitre_url.startswith("https://attack.mitre.org/techniques/T"))

    def test_normal_use_raises_nothing(self):
        self.staff_login()
        self.fc.get("/staff/members?q=Smith")
        for member_id in (2, 3, 4):
            self.fc.get(f"/staff/members/{member_id}")
        self.member_login()
        self.redeem(1)
        self.assertEqual(self.alerts(), [])

    def test_canary_profile_view_is_critical(self):
        canary = self.canaries()[0]
        self.staff_login()
        self.fc.get(f"/staff/members/{canary}")
        alert = self.alerts("LL-001")[0]
        self.assertEqual((alert["severity"], alert["mitre"], alert["rule_key"]),
                         ("critical", "T1213", MANAGER))
        self.assertEqual(alert["details"]["canary_members"], [str(canary)])

    def test_canary_in_search_results(self):
        surname = self.shop("SELECT last_name FROM members WHERE id=?",
                            (self.canaries()[0],))[0][0]
        self.staff_login()
        self.fc.get(f"/staff/members?q={surname}")
        self.assertEqual(self.alerts("LL-001")[0]["details"]["via"], "member.search")

    def test_honey_account_login_attempt(self):
        self.member_login(self.honey()[0], "any-password")
        alert = self.alerts("LL-002")[0]
        self.assertEqual((alert["mitre"], alert["details"]["account"]),
                         ("T1110.004", self.honey()[0]))

    def test_failed_login_burst_is_one_alert_with_hits(self):
        self.mode("vulnerable")
        for _ in range(14):
            self.staff_login(password="wrong")
        bursts = self.alerts("LL-003")
        self.assertEqual(len(bursts), 1)                       # de-duplicated
        self.assertEqual(bursts[0]["hits"], 5)                 # attempts 10 to 14
        self.assertEqual(bursts[0]["rule_key"], "staff:127.0.0.1")

    def test_nine_failures_stay_below_threshold(self):
        self.mode("vulnerable")
        for _ in range(9):
            self.staff_login(password="wrong")
        self.assertEqual(self.alerts("LL-003"), [])

    def test_many_accounts_from_one_source(self):
        for i in range(5):
            self.member_login(f"shopper{i}@example.com", "wrong")
        alert = self.alerts("LL-004")[0]
        self.assertEqual(alert["details"]["accounts_in_window"], 5)

    def test_database_error_flags_injection(self):
        self.store.log(app="freshcart", portal="staff", event_type="db.query", outcome="error",
                       mode="vulnerable", session_id="s1", src_ip="127.0.0.1",
                       details={"error": "unrecognized token"})
        self.assertEqual(self.alerts("LL-005")[0]["details"]["field"], "database error")

    def test_injection_pattern_ignores_ordinary_apostrophes(self):
        self.assertIsNone(SQLI_PATTERN.search("O'Brien"))
        self.assertIsNone(SQLI_PATTERN.search("D'Souza"))
        self.assertIsNotNone(SQLI_PATTERN.search("x' OR"))

    def test_bulk_record_access(self):
        self.staff_login()
        canaries = set(self.canaries())
        ids = [i for i in range(1, 40) if i not in canaries][:15]
        for member_id in ids:
            self.fc.get(f"/staff/members/{member_id}")
        alert = self.alerts("LL-006")[0]
        self.assertEqual((alert["rule_key"], alert["details"]["members_in_window"]),
                         (MANAGER, 15))

    def test_repeated_denials_for_checkout_role(self):
        self.staff_login(CHECKOUT, CHECKOUT_PW)
        for member_id in (2, 3, 4):
            self.fc.get(f"/staff/members/{member_id}")
        alert = self.alerts("LL-008")[0]
        self.assertEqual((alert["severity"], alert["details"]["role"]), ("medium", "checkout"))

    def test_abnormal_redemption_in_vulnerable_mode(self):
        self.mode("vulnerable")
        self.member_login()
        self.redeem(20)
        alert = self.alerts("LL-007")[0]
        self.assertEqual((alert["mitre"], alert["details"]["vouchers"]), ("T1657", 20))

    def test_soc_events_are_not_scanned(self):
        for _ in range(12):
            self.analyst_login(password="wrong")
        self.assertEqual(self.alerts(), [])


class TestTriage(Detection):
    def raise_one(self):
        self.member_login(self.honey()[0], "x")
        return self.alerts("LL-002")[0]

    def test_alert_page_shows_rule_and_related_events(self):
        alert = self.raise_one()
        self.analyst_login()
        page = self.soc.get(f"/alerts/{alert['id']}").get_data(as_text=True)
        self.assertIn("Login attempt on a honey account", page)
        self.assertIn("T1110.004", page)
        self.assertIn("Brute Force: Credential Stuffing", page)
        self.assertNotIn("attack.mitre.org", page)          # shown as text, no outside links
        self.assertIn("auth.login", page)
        self.assertEqual(self.soc.get("/alerts/9999").status_code, 404)

    def test_open_count_in_navigation_and_overview(self):
        self.raise_one()
        self.analyst_login()
        page = self.soc.get("/").get_data(as_text=True)
        self.assertRegex(page, r'Alerts <span class="count">1</span>')
        self.assertIn("Open alerts", page)

    def test_triage_updates_status_owner_and_notes(self):
        alert = self.raise_one()
        self.analyst_login()
        path = f"/alerts/{alert['id']}"
        self.post(self.soc, path, {"status": "investigating", "assign": "me",
                                   "note": "Checking the source address."})
        updated = self.store.alert(alert["id"])
        self.assertEqual((updated["status"], updated["assignee"]), ("investigating", ANALYST))
        self.assertIn("Checking the source address.", updated["notes"])
        self.post(self.soc, path, {"status": "resolved", "note": "Blocked the IP."})
        self.assertEqual(self.store.alert(alert["id"])["status"], "resolved")
        self.assertEqual(len(self.store.alert(alert["id"])["note_lines"]), 2)
        changes = [e["details"]["status_to"] for e in self.events(event_type="alert.update")]
        self.assertEqual(changes, ["investigating", "resolved"])

    def test_resolved_alert_leaves_open_queue(self):
        alert = self.raise_one()
        self.store.update_alert(alert["id"], ANALYST, status="resolved")
        self.analyst_login()
        self.assertIn(b"No open alerts", self.soc.get("/alerts").data)
        self.assertIn(b"Login attempt on a honey account",
                      self.soc.get("/alerts?view=resolved").data)

    def test_triage_requires_csrf_and_valid_status(self):
        alert = self.raise_one()
        self.analyst_login()
        resp = self.soc.post(f"/alerts/{alert['id']}", data={"status": "resolved"})
        self.assertEqual(resp.status_code, 400)
        tok = token(self.soc.get(f"/alerts/{alert['id']}"))
        resp = self.soc.post(f"/alerts/{alert['id']}", data={"status": "deleted",
                                                             "csrf_token": tok})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.store.alert(alert["id"])["status"], "new")

    def test_new_activity_after_resolving_opens_a_new_alert(self):
        alert = self.raise_one()
        self.store.update_alert(alert["id"], ANALYST, status="resolved")
        self.raise_one()
        self.assertEqual(len(self.alerts("LL-002")), 2)


class TestSimulator(Detection):
    def run_sim(self, days):
        old = os.environ.get("LOYALOCK_DATA_DIR")
        os.environ["LOYALOCK_DATA_DIR"] = str(self.dir)
        try:
            store = SecurityStore(self.dir)
            return simulate.Simulator(store, self.dir / config.SHOP_DB_NAME, days, seed=3).run()
        finally:
            if old is None:
                os.environ.pop("LOYALOCK_DATA_DIR", None)
            else:
                os.environ["LOYALOCK_DATA_DIR"] = old

    def test_normal_week_raises_no_alerts(self):
        count, alerts = self.run_sim(7)
        self.assertGreater(count, 300)
        self.assertEqual(alerts, [])

    def test_simulated_events_are_marked_and_never_touch_traps(self):
        self.run_sim(3)
        rows, _ = self.store.events({"app": "freshcart"}, limit=5000)
        self.assertTrue(rows)
        self.assertTrue(all(e["details"].get("simulated") for e in rows))
        canaries = {str(c) for c in self.canaries()}
        honey = set(self.honey())
        self.assertFalse({e["target"] for e in rows} & canaries)
        self.assertFalse({e["actor"] for e in rows} & honey)

    def test_simulator_leaves_shop_data_alone(self):
        before = self.shop("SELECT SUM(points) FROM members")[0][0]
        self.run_sim(2)
        self.assertEqual(self.shop("SELECT SUM(points) FROM members")[0][0], before)


if __name__ == "__main__":
    unittest.main()
