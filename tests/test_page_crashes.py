"""Tests for two pages that used to answer with error 500."""
import sqlite3
from contextlib import closing

from loyalock import config
from tests.test_lab import EMAIL, Lab, setUpModule, tearDownModule  # noqa: F401

TOO_BIG = "9" * 20                     # more than the database can hold


class TestPageCrashes(Lab):
    def test_numbers_too_big_for_the_database_are_not_found(self):
        self.analyst_login()
        self.staff_login()
        for client, page in ((self.soc, f"/events?page={TOO_BIG}"), (self.soc, f"/alerts/{TOO_BIG}"),
                             (self.fc, f"/staff/members/{TOO_BIG}")):
            with self.subTest(page=page):
                self.assertEqual(client.get(page).status_code, 404)

    def test_a_deleted_member_is_signed_out(self):
        self.member_login()
        with closing(sqlite3.connect(self.dir / config.SHOP_DB_NAME)) as conn:
            conn.execute("DELETE FROM members WHERE email=?", (EMAIL,))
            conn.commit()
        self.assertEqual(self.fc.get("/rewards").headers.get("Location"), "/rewards/login")
        self.assertEqual(self.fc.get("/rewards/login").status_code, 200)
