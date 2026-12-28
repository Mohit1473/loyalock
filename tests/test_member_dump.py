"""Test that stealing the whole member list sets off the trap records."""
import shutil
import tempfile
import unittest
from pathlib import Path

import freshcart
from loyalock import labctl
from tests.test_lab import MANAGER, MANAGER_PW


class TestMemberDump(unittest.TestCase):
    def test_dumping_every_member_raises_the_canary_alert(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        labctl.reset(folder, members=150)          # the trap records are the last ones
        app = freshcart.create_app(folder)
        store = app.config["STORE"]
        labctl.set_mode("vulnerable", folder, store=store)
        client = app.test_client()
        client.post("/staff/login", data={"username": MANAGER, "password": MANAGER_PW})
        client.get("/staff/members", query_string={"q": "' OR 1=1 --"})

        search = store.events({"event_type": "member.search"})[0][0]
        self.assertEqual(search["details"]["results"], 150)
        alert = next((a for a in store.alerts() if a["rule_id"] == "LL-001"), None)
        self.assertIsNotNone(alert, "the whole member list was taken and LL-001 stayed silent")
        self.assertEqual(sorted(alert["details"]["canary_members"]),
                         sorted(str(i) for i in store.get_json("canary_members")))
