"""Tests that nothing is lost or doubled when several people save at the same moment."""
import shutil
import tempfile
import threading
import unittest

from loyalock.security_store import SecurityStore, now_utc

PEOPLE = 8


class TestSavingTogether(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        self.store = SecurityStore(folder)

    def together(self, action):
        """Run action(0), action(1), ... at the same moment, one for each person."""
        start, errors = threading.Barrier(PEOPLE), []

        def run(n):
            start.wait()
            try:
                action(n)
            except Exception as exc:
                errors.append(repr(exc))
        threads = [threading.Thread(target=run, args=(n,)) for n in range(PEOPLE)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def raise_alert(self, key="ip"):
        event = {"ts": now_utc(), "session_id": "s", "src_ip": "127.0.0.1", "id": 1}
        return self.store.raise_alert(rule_id="LL-003", title="Test", severity="high", mitre="T1110",
                                      rule_key=key, event=event)[0]

    def test_every_note_is_kept(self):
        alert = self.raise_alert()
        self.together(lambda n: self.store.update_alert(alert, f"analyst-{n}", note=f"note {n}"))
        notes = [item["text"] for item in self.store.alert(alert)["note_items"]]
        self.assertEqual(sorted(notes), [f"note {n}" for n in range(PEOPLE)])

    def test_every_playbook_step_is_kept(self):
        alert = self.raise_alert()
        self.together(lambda n: self.store.set_playbook_step(alert, f"step-{n}", True, "analyst"))
        self.assertEqual(len(self.store.alert(alert)["playbook"]), PEOPLE)

    def test_repeats_become_one_alert(self):
        self.together(lambda n: self.raise_alert())
        self.assertEqual([a["hits"] for a in self.store.alerts()], [PEOPLE])

    def test_the_same_block_is_added_once(self):
        self.together(lambda n: self.store.add_block("ip", "203.0.113.9", "test", f"analyst-{n}"))
        self.assertEqual(len(self.store.blocks()), 1)

    def test_a_failed_change_saves_nothing(self):
        alert = self.raise_alert()
        with self.assertRaises(RuntimeError):
            with self.store._change() as conn:
                conn.execute("UPDATE alerts SET notes='half done' WHERE id=?", (alert,))
                raise RuntimeError("crashed halfway")
        self.assertIsNone(self.store.alert(alert)["notes"])
