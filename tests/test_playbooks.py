"""Tests for Phase 3b: response playbooks, closing rules, response times and
incident reports."""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from loyalock import playbooks
from loyalock.detections import RULES
from loyalock.security_store import SecurityStore, minutes_between
from tests import test_lab as base
from tests.test_lab import ANALYST, CHECKOUT, CHECKOUT_PW, MANAGER


def setUpModule():
    base.setUpModule()


def tearDownModule():
    base.tearDownModule()


class TestPlaybookContent(unittest.TestCase):
    def test_every_detection_has_a_playbook(self):
        self.assertEqual(set(playbooks.PLAYBOOKS), set(RULES))

    def test_playbooks_are_well_formed(self):
        phases = {key for key, _ in playbooks.PHASES}
        actions = playbooks.LINK_ACTIONS | set(playbooks.BLOCK_ACTIONS)
        for rule_id, book in playbooks.PLAYBOOKS.items():
            with self.subTest(rule=rule_id):
                ids = [s.step_id for s in book.steps]
                self.assertEqual(len(ids), len(set(ids)), "step IDs must be unique")
                self.assertTrue(all(s.phase in phases for s in book.steps))
                self.assertTrue(all(s.action is None or s.action in actions for s in book.steps))
                self.assertTrue(all(s.text and s.why for s in book.steps))
                self.assertTrue(book.phase("investigate") and book.phase("contain"))
                self.assertTrue(book.step("close-note").required)
                self.assertTrue(any(s.required for s in book.phase("investigate")))

    def test_blocks_complete_the_matching_steps(self):
        self.assertEqual(playbooks.steps_completed_by_block("LL-006", "staff_account"),
                         ["lock-staff"])
        self.assertEqual(playbooks.steps_completed_by_block("LL-007", "redemptions"), ["freeze"])
        self.assertIn("lock-account", playbooks.steps_completed_by_block("LL-009",
                                                                          "member_account"))
        self.assertEqual(playbooks.steps_completed_by_block("LL-001", "redemptions"), [])
        self.assertEqual(playbooks.steps_completed_by_block("LL-999", "ip"), [])


class Playbooks(base.Lab):
    def denials_alert(self):
        """LL-008: the checkout account tries three profiles in secure mode."""
        self.staff_login(CHECKOUT, CHECKOUT_PW)
        for member_id in (2, 3, 4):
            self.fc.get(f"/staff/members/{member_id}")
        [alert] = [a for a in self.store.alerts() if a["rule_id"] == "LL-008"]
        return alert

    def bulk_alert(self):
        """LL-006: the manager opens 15 different profiles."""
        self.staff_login()
        for member_id in range(1, 16):
            self.fc.get(f"/staff/members/{member_id}")
        [alert] = [a for a in self.store.alerts() if a["rule_id"] == "LL-006"]
        return alert

    def page(self, alert_id):
        return self.soc.get(f"/alerts/{alert_id}").get_data(as_text=True)

    def tick(self, alert_id, step, done=True):
        return self.post(self.soc, f"/alerts/{alert_id}/step",
                         {"step": step, "done": "1" if done else "0"}, page=f"/alerts/{alert_id}")

    def triage(self, alert_id, status, note=""):
        return self.post(self.soc, f"/alerts/{alert_id}", {"status": status, "note": note})

    def contain(self, alert_id, kind, value):
        return self.post(self.soc, "/response/block",
                         {"kind": kind, "value": value, "reason": f"Alert #{alert_id}",
                          "alert_id": str(alert_id), "next": f"/alerts/{alert_id}"},
                         page=f"/alerts/{alert_id}")


class TestAlertPage(Playbooks):
    def test_alert_page_shows_its_playbook(self):
        alert = self.denials_alert()
        self.analyst_login()
        page = self.page(alert["id"])
        self.assertIn('id="playbook"', page)
        self.assertIn("A staff account keeps asking for records its role", page)
        for label in ("Investigate", "Contain", "Recover", "Close"):
            self.assertIn(f'<h3 class="pb-phase">{label}</h3>', page)
        self.assertIn("0 of 5", page)
        self.assertIn(f"Lock staff account {CHECKOUT}", page)
        self.assertIn("Download incident report", page)

    def test_ticking_a_step_is_saved_and_audited(self):
        alert = self.denials_alert()
        self.analyst_login()
        self.assertEqual(self.tick(alert["id"], "attempts").status_code, 302)
        saved = self.store.alert(alert["id"])
        self.assertEqual(saved["playbook"]["attempts"]["by"], ANALYST)
        self.assertIsNotNone(saved["acknowledged"])
        e = self.last(event_type="alert.playbook")
        self.assertEqual((e["details"]["step"], e["details"]["done"]), ("attempts", True))
        self.assertIn("Done by analyst", self.page(alert["id"]))
        self.tick(alert["id"], "attempts", done=False)
        self.assertNotIn("attempts", self.store.alert(alert["id"])["playbook"])

    def test_step_route_checks_its_input(self):
        alert = self.denials_alert()
        self.analyst_login()
        self.assertEqual(self.tick(alert["id"], "no-such-step").status_code, 400)
        self.assertEqual(self.tick(9999, "attempts").status_code, 404)
        no_token = self.soc.post(f"/alerts/{alert['id']}/step", data={"step": "attempts"})
        self.assertEqual(no_token.status_code, 400)

    def test_steps_need_an_analyst(self):
        alert = self.denials_alert()
        resp = self.soc.post(f"/alerts/{alert['id']}/step", data={"step": "attempts"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])


class TestContainmentFromAlerts(Playbooks):
    def test_block_from_alert_ticks_step_and_marks_contained(self):
        alert = self.bulk_alert()
        self.analyst_login()
        self.contain(alert["id"], "staff_account", MANAGER)
        saved = self.store.alert(alert["id"])
        self.assertIn("lock-staff", saved["playbook"])
        self.assertIsNotNone(saved["contained"])
        [block] = self.store.alert_blocks(alert["id"])
        self.assertEqual((block["kind"], block["value"]), ("staff_account", MANAGER))
        e = self.last(event_type="response.block")
        self.assertEqual(e["details"]["alert_id"], alert["id"])
        self.assertEqual(self.fc.get("/staff/members/20").status_code, 403)   # contained
        self.assertIn(f"staff account {MANAGER}: blocked", self.page(alert["id"]))

    def test_block_without_alert_changes_no_alert(self):
        alert = self.bulk_alert()
        self.analyst_login()
        self.post(self.soc, "/response/block",
                  {"kind": "staff_account", "value": MANAGER, "reason": "manual"},
                  page="/response")
        saved = self.store.alert(alert["id"])
        self.assertEqual((saved["playbook"], saved["contained"]), ({}, None))


class TestRiskAlertAccounts(Playbooks):
    def test_only_signed_in_accounts_are_offered_for_locking(self):
        """Names typed at a sign-in form aren't accounts, so there's nothing to lock."""
        self.staff_login()
        self.post(self.fc, "/staff/login", {"username": "t1@example.com", "password": "x"})
        last = self.last()
        alert_id, _ = self.store.raise_alert(
            rule_id="LL-009", title="Unusual behaviour (risk model)", severity="medium",
            mitre="", rule_key="staff:127.0.0.1:x", event=last,
            details={"risk": 90, "portal": "staff", "accounts": [MANAGER, "t1@example.com"],
                     "signed_in": [MANAGER], "reasons": []})
        self.analyst_login()
        page = self.page(alert_id)
        self.assertIn(f"Lock staff account {MANAGER}", page)
        self.assertNotIn("Lock staff account t1@example.com", page)

    def test_older_risk_alerts_fall_back_to_accounts_seen_signed_in(self):
        self.staff_login()
        self.post(self.fc, "/staff/login", {"username": "t1@example.com", "password": "x"})
        alert_id, _ = self.store.raise_alert(
            rule_id="LL-009", title="Unusual behaviour (risk model)", severity="medium",
            mitre="", rule_key="staff:127.0.0.1:y", event=self.last(),
            details={"risk": 90, "portal": "staff", "accounts": [MANAGER, "t1@example.com"],
                     "reasons": []})
        self.analyst_login()
        page = self.page(alert_id)
        self.assertNotIn("Lock staff account t1@example.com", page)


class TestClosingRules(Playbooks):
    def test_resolving_needs_a_note_when_required_steps_are_left(self):
        alert = self.denials_alert()
        self.analyst_login()
        resp = self.triage(alert["id"], "resolved")
        self.assertEqual(self.store.alert(alert["id"])["status"], "new")
        page = self.soc.get(resp.headers["Location"]).get_data(as_text=True)
        self.assertIn("required playbook steps are not done", page)

    def test_false_positive_needs_a_reason(self):
        alert = self.denials_alert()
        self.analyst_login()
        self.triage(alert["id"], "false_positive")
        self.assertEqual(self.store.alert(alert["id"])["status"], "new")
        self.triage(alert["id"], "false_positive", "Old bookmark; confirmed with manager.")
        saved = self.store.alert(alert["id"])
        self.assertEqual(saved["status"], "false_positive")
        self.assertIsNotNone(saved["closed"])

    def test_closing_with_a_note_records_skipped_steps(self):
        alert = self.denials_alert()
        self.analyst_login()
        self.tick(alert["id"], "attempts")
        self.triage(alert["id"], "resolved", "Lab test, nothing further.")
        saved = self.store.alert(alert["id"])
        self.assertEqual(saved["status"], "resolved")
        self.assertIn("close-note", saved["playbook"])
        e = self.last(event_type="alert.update")
        self.assertEqual(e["details"]["skipped_steps"], ["talk"])

    def test_closing_with_every_required_step_still_wants_a_note(self):
        alert = self.denials_alert()
        self.analyst_login()
        for step in ("attempts", "talk"):
            self.tick(alert["id"], step)
        self.triage(alert["id"], "resolved")
        self.assertEqual(self.store.alert(alert["id"])["status"], "new")
        self.triage(alert["id"], "resolved", "Handled.")
        self.assertEqual(self.last(event_type="alert.update")["details"]["skipped_steps"], [])

    def test_investigating_needs_no_note_and_reopening_clears_closed(self):
        alert = self.denials_alert()
        self.analyst_login()
        self.triage(alert["id"], "investigating")
        self.assertEqual(self.store.alert(alert["id"])["status"], "investigating")
        self.triage(alert["id"], "resolved", "Done.")
        self.assertIsNotNone(self.store.alert(alert["id"])["closed"])
        self.triage(alert["id"], "investigating")
        self.assertIsNone(self.store.alert(alert["id"])["closed"])


class TestResponseTimes(Playbooks):
    def test_alert_and_overview_show_response_times(self):
        alert = self.bulk_alert()
        self.analyst_login()
        self.contain(alert["id"], "staff_account", MANAGER)
        self.triage(alert["id"], "resolved", "Contained.")
        page = self.page(alert["id"])
        for label in ("Acknowledged", "Contained", "Closed"):
            self.assertIn(f"<dt>{label}</dt>", page)
        overview = self.soc.get("/").get_data(as_text=True)
        self.assertIn("Median time to contain, 7 days", overview)
        self.assertIn("1 of 1 alerts contained", overview)

    def test_metrics_use_medians(self):
        store = SecurityStore(self.dir)
        start = datetime.now(timezone.utc) - timedelta(hours=1)
        with closing(sqlite3.connect(store.path)) as conn:
            for i, contain_after in enumerate((2, 4, 30)):
                created = start + timedelta(minutes=i)
                conn.execute("INSERT INTO alerts (created, rule_id, title, severity, status,"
                             " contained) VALUES (?, 'LL-003', 't', 'high', 'new', ?)",
                             (created.isoformat(), (created + timedelta(minutes=contain_after))
                              .isoformat()))
            conn.commit()
        m = store.response_metrics()
        self.assertEqual((m["alerts"], m["contained"], m["closed"]), (3, 3, 0))
        self.assertAlmostEqual(m["median_contained"], 4)
        self.assertIsNone(m["median_closed"])

    def test_minutes_between(self):
        self.assertEqual(minutes_between("2026-12-19T09:00:00+00:00",
                                         "2026-12-19T09:30:00+00:00"), 30)
        self.assertEqual(minutes_between("2026-12-19T09:30:00+00:00",
                                         "2026-12-19T09:00:00+00:00"), 0)


class TestIncidentReport(Playbooks):
    def test_report_downloads_as_markdown(self):
        alert = self.bulk_alert()
        self.analyst_login()
        self.contain(alert["id"], "staff_account", MANAGER)
        self.triage(alert["id"], "resolved", "Account locked | reviewed.")
        resp = self.soc.get(f"/alerts/{alert['id']}/report.md")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "text/markdown")
        self.assertIn(f'loyalock-incident-{alert["id"]}.md', resp.headers["Content-Disposition"])
        text = resp.get_data(as_text=True)
        for heading in ("# Incident report", "## Summary", "## Response", "### Containment",
                        "## Analyst notes", "## Related events"):
            self.assertIn(heading, text)
        self.assertIn("- [x] If there's no good reason, lock the staff account.", text)
        self.assertIn(f"staff account {MANAGER}", text)
        self.assertIn("Account locked | reviewed.", text)
        self.assertRegex(text, r"\| \d{2} \w{3} \d{2}:\d{2}:\d{2} \| member\.view \|")
        self.assertEqual(self.last(event_type="alert.report")["details"]["alert_id"], alert["id"])

    def test_report_escapes_table_cells(self):
        self.store.log(app="freshcart", portal="staff", event_type="auth.login",
                       outcome="failure", mode="secure", actor="pipe|name", src_ip="10.0.0.9",
                       details={"reason": "bad_credentials"})
        alert_id, _ = self.store.raise_alert(rule_id="LL-003", title="t", severity="high",
                                             mitre="T1110", rule_key="staff:10.0.0.9",
                                             event={"ts": self.last()["ts"],
                                                    "src_ip": "10.0.0.9"})
        self.analyst_login()
        text = self.soc.get(f"/alerts/{alert_id}/report.md").get_data(as_text=True)
        self.assertIn("pipe\\|name", text)

    def test_report_needs_an_analyst_and_a_real_alert(self):
        self.assertEqual(self.soc.get("/alerts/1/report.md").status_code, 302)
        self.analyst_login()
        self.assertEqual(self.soc.get("/alerts/9999/report.md").status_code, 404)


class TestMigration(unittest.TestCase):
    def test_older_databases_gain_the_new_columns(self):
        tmp = Path(tempfile.mkdtemp())
        with closing(sqlite3.connect(tmp / "security.db")) as conn:
            conn.executescript("""
                CREATE TABLE alerts (id INTEGER PRIMARY KEY, created TEXT NOT NULL,
                    rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
                    mitre TEXT, status TEXT NOT NULL DEFAULT 'new', session_id TEXT,
                    src_ip TEXT, details TEXT, assignee TEXT, notes TEXT);
                CREATE TABLE blocks (id INTEGER PRIMARY KEY, created TEXT NOT NULL,
                    kind TEXT NOT NULL, value TEXT NOT NULL, reason TEXT NOT NULL,
                    created_by TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
                    lifted TEXT, lifted_by TEXT);
                INSERT INTO alerts (created, rule_id, title, severity)
                    VALUES ('2026-12-01T00:00:00+00:00', 'LL-003', 'old', 'high');
            """)
        store = SecurityStore(tmp)
        with closing(sqlite3.connect(tmp / "security.db")) as conn:
            alert_cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
            block_cols = {r[1] for r in conn.execute("PRAGMA table_info(blocks)")}
        self.assertTrue({"playbook", "acknowledged", "contained", "closed"} <= alert_cols)
        self.assertIn("alert_id", block_cols)
        self.assertEqual(store.alerts()[0]["playbook"], {})


if __name__ == "__main__":
    unittest.main()
