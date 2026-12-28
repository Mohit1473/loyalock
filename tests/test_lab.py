"""Tests for Loyalock: FreshCart (both modes), the SOC console and the lab controller.

The fake data is built once (password hashing is slow), then copied into a
fresh folder for each test, so tests never affect each other.
"""
import json
import re
import shutil
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import freshcart
import lab
import soc
from loyalock import config, labctl
from loyalock.data import DEMO_MEMBER, DEMO_MEMBERS, DEMO_STAFF, POINTS_PER_VOUCHER, seed
from loyalock.queries import DAILY_POINTS_CAP, MAX_VOUCHERS_PER_REQUEST, RedeemRefused, redeem_secure
from loyalock.security_store import DEMO_ANALYST, SecurityStore

ADMIN, ADMIN_PW = DEMO_STAFF[0][0], DEMO_STAFF[0][1]
MANAGER, MANAGER_PW = DEMO_STAFF[1][0], DEMO_STAFF[1][1]
CHECKOUT, CHECKOUT_PW = DEMO_STAFF[2][0], DEMO_STAFF[2][1]
EMAIL, MEMBER_PW = DEMO_MEMBER
ANALYST, ANALYST_PW = DEMO_ANALYST[0], DEMO_ANALYST[1]
TEMPLATE = None


def setUpModule():
    global TEMPLATE
    TEMPLATE = Path(tempfile.mkdtemp())
    labctl.reset(TEMPLATE, members=40)


def tearDownModule():
    shutil.rmtree(TEMPLATE, ignore_errors=True)


def token(resp):
    m = re.search(r'name="csrf_token" value="([^"]+)"', resp.get_data(as_text=True))
    return m.group(1) if m else ""


class Lab(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for name in (config.SHOP_DB_NAME, config.SECURITY_DB_NAME, config.EVENTS_FILE_NAME):
            shutil.copy(TEMPLATE / name, self.dir / name)
        self.fc_app = freshcart.create_app(self.dir)
        self.soc_app = soc.create_app(self.dir)
        self.store = self.fc_app.config["STORE"]
        self.fc = self.fc_app.test_client()
        self.soc = self.soc_app.test_client()

    # ---- helpers ----------------------------------------------------------
    def mode(self, m):
        labctl.set_mode(m, self.dir, store=self.store)

    def post(self, client, path, data, page=None):
        """POST a form the way a browser does: fetch the page, send its CSRF token."""
        data = dict(data)
        data.setdefault("csrf_token", token(client.get(page or path)))
        return client.post(path, data=data)

    def staff_login(self, username=MANAGER, password=MANAGER_PW):
        return self.post(self.fc, "/staff/login", {"username": username, "password": password})

    def member_login(self, email=EMAIL, password=MEMBER_PW):
        return self.post(self.fc, "/rewards/login", {"email": email, "password": password})

    def redeem(self, n):
        self.post(self.fc, "/rewards/redeem", {"vouchers": str(n)}, page="/rewards")
        return self.fc.get("/rewards")

    def analyst_login(self, username=ANALYST, password=ANALYST_PW):
        return self.post(self.soc, "/login", {"username": username, "password": password})

    def shop(self, sql, params=()):
        with closing(sqlite3.connect(self.dir / config.SHOP_DB_NAME)) as conn:
            return conn.execute(sql, params).fetchall()

    def set_points(self, points):
        with closing(sqlite3.connect(self.dir / config.SHOP_DB_NAME)) as conn:
            conn.execute("UPDATE members SET points=? WHERE email=?", (points, EMAIL))
            conn.commit()

    def points(self):
        return self.shop("SELECT points FROM members WHERE email=?", (EMAIL,))[0][0]

    def events(self, **filters):
        rows, _ = self.store.events(filters, limit=1000)
        return list(reversed(rows))                    # oldest first

    def last(self, **filters):
        return self.events(**filters)[-1]


# =========================================================================
class TestLabController(Lab):
    def test_reset_builds_data_and_starts_secure(self):
        self.assertEqual(self.store.get_mode(), "secure")
        self.assertEqual(self.shop("SELECT COUNT(*) FROM members")[0][0], 40)
        self.assertIsNotNone(self.store.check_analyst(ANALYST, ANALYST_PW))

    def test_mode_change_is_an_audited_event(self):
        self.mode("vulnerable")
        e = self.last(event_type="lab.mode_change")
        self.assertEqual((e["app"], e["details"]["from"], e["details"]["to"]),
                         ("lab", "secure", "vulnerable"))

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            labctl.set_mode("off", self.dir, store=self.store)

    def test_warning_strip_only_in_vulnerable_mode(self):
        self.assertNotIn(b"lab-ribbon", self.fc.get("/rewards/login").data)
        self.mode("vulnerable")
        self.assertIn(b"Vulnerable build running", self.fc.get("/rewards/login").data)

    def test_home_page_reads_like_a_shop(self):
        page = self.fc.get("/").get_data(as_text=True)
        self.assertIn("Welcome to FreshCart", page)
        for word in ("fictional", "fake", "lab", "target"):
            self.assertNotIn(word, page.lower())

    def test_sign_in_pages_show_no_demo_login_hints(self):
        for path in ("/staff/login", "/rewards/login"):
            with self.subTest(path=path):
                self.assertNotIn(b"seed.py", self.fc.get(path).data)

    def test_shop_has_no_mode_switch(self):
        self.assertEqual(self.fc.post("/mode", data={"mode": "vulnerable"}).status_code, 404)
        self.assertNotIn(b'name="mode"', self.fc.get("/").data)

    def test_soc_cannot_change_mode(self):
        self.analyst_login()
        self.assertEqual(self.soc.post("/mode", data={"mode": "vulnerable"}).status_code, 404)

    def test_cli_mode_and_export(self):
        env_dir = config.os.environ.get("LOYALOCK_DATA_DIR")
        config.os.environ["LOYALOCK_DATA_DIR"] = str(self.dir)
        try:
            self.assertEqual(lab.main(["--mode", "vulnerable"]), 0)
            self.assertEqual(self.store.get_mode(), "vulnerable")
            out = self.dir / "export.jsonl"
            self.assertEqual(lab.main(["--export", str(out)]), 0)
            lines = [json.loads(x) for x in out.read_text().splitlines()]
            self.assertTrue(any(e["event_type"] == "lab.mode_change" for e in lines))
        finally:
            if env_dir is None:
                config.os.environ.pop("LOYALOCK_DATA_DIR", None)
            else:
                config.os.environ["LOYALOCK_DATA_DIR"] = env_dir

    def test_cli_lists_every_app_login(self):
        env_dir = config.os.environ.get("LOYALOCK_DATA_DIR")
        config.os.environ["LOYALOCK_DATA_DIR"] = str(self.dir)
        try:
            self.assertEqual(lab.main(["--logins"]), 0)
        finally:
            if env_dir is None:
                config.os.environ.pop("LOYALOCK_DATA_DIR", None)
            else:
                config.os.environ["LOYALOCK_DATA_DIR"] = env_dir
        import csv
        with open(self.dir / "member_logins.csv", newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        app_members = self.shop("SELECT COUNT(*) FROM members WHERE has_app = 1")[0][0]
        honey = self.store.get_json("honey_accounts")
        self.assertEqual(len(honey), 2)
        self.assertEqual(len(rows), app_members - len(honey))      # honey accounts stay hidden
        self.assertFalse({r["email"] for r in rows} & set(honey))
        # every listed login really works
        for row in rows[:3] + rows[-2:]:
            with self.subTest(email=row["email"]):
                self.assertEqual(self.member_login(row["email"], row["password"]).status_code, 302)
                self.post(self.fc, "/rewards/logout", {}, page="/rewards")

    def test_same_seed_same_data(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        seed(self.dir / "a.db", members=10, now=now)
        seed(self.dir / "b.db", members=10, now=now)
        q = "SELECT card_number, email, points FROM members ORDER BY id"
        with closing(sqlite3.connect(self.dir / "a.db")) as a, \
             closing(sqlite3.connect(self.dir / "b.db")) as b:
            self.assertEqual(a.execute(q).fetchall(), b.execute(q).fetchall())

    def test_only_fake_contact_details(self):
        rows = self.shop("SELECT email, phone FROM members")
        self.assertTrue(all(e.endswith("@example.com") and " 5550 " in p for e, p in rows))


# =========================================================================
class TestNetworkGuard(Lab):
    def test_remote_requests_refused_by_both_apps(self):
        for client in (self.fc, self.soc):
            resp = client.get("/", environ_base={"REMOTE_ADDR": "203.0.113.9"})
            self.assertEqual(resp.status_code, 403)
            self.assertIn(b"only", resp.data)
            self.assertIn(b"this computer", resp.data)


# =========================================================================
class TestSecureHardening(Lab):
    def test_security_headers_and_request_id(self):
        resp = self.fc.get("/staff/login")
        for header in ("Content-Security-Policy", "X-Frame-Options",
                       "X-Content-Type-Options", "Referrer-Policy"):
            self.assertIn(header, resp.headers)
        self.assertRegex(resp.headers["X-Request-ID"], r"^[0-9a-f]{12}$")

    def test_vulnerable_mode_drops_headers(self):
        self.mode("vulnerable")
        resp = self.fc.get("/staff/login")
        self.assertNotIn("Content-Security-Policy", resp.headers)
        self.assertIn("X-Request-ID", resp.headers)

    def test_cookie_flags_follow_mode(self):
        cookie = self.fc.get("/").headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.mode("vulnerable")
        fresh = self.fc_app.test_client()
        cookie = fresh.get("/").headers["Set-Cookie"]
        self.assertNotIn("HttpOnly", cookie)
        self.assertNotIn("SameSite", cookie)

    def test_csrf_required_in_secure_mode(self):
        resp = self.fc.post("/staff/login", data={"username": MANAGER, "password": MANAGER_PW})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.last(event_type="security.csrf_rejected")["outcome"], "denied")

    def test_csrf_not_checked_in_vulnerable_mode(self):
        self.mode("vulnerable")
        resp = self.fc.post("/staff/login", data={"username": MANAGER, "password": MANAGER_PW})
        self.assertEqual(resp.status_code, 302)

    def test_session_id_rotates_at_login_in_secure_mode(self):
        self.fc.get("/")
        self.staff_login()
        login = self.last(event_type="auth.login", outcome="success")
        self.assertIsNotNone(login["details"]["previous_session"])
        self.assertNotEqual(login["details"]["previous_session"], login["session_id"])

    def test_session_id_kept_at_login_in_vulnerable_mode(self):
        self.mode("vulnerable")
        self.staff_login()
        login = self.last(event_type="auth.login", outcome="success")
        self.assertIsNone(login["details"]["previous_session"])

    def test_logout_must_be_posted(self):
        self.staff_login()
        self.assertEqual(self.fc.get("/staff/logout").status_code, 405)


# =========================================================================
class TestStaffPortal(Lab):
    def test_login_works_in_both_modes(self):
        for m in ("secure", "vulnerable"):
            with self.subTest(mode=m):
                self.mode(m)
                resp = self.staff_login()
                self.assertEqual(resp.status_code, 302)
                self.post(self.fc, "/staff/logout", {}, page="/staff/members")

    def test_wrong_password_rejected_and_logged(self):
        self.assertEqual(self.staff_login(password="nope").status_code, 401)
        e = self.last(event_type="auth.login")
        self.assertEqual((e["outcome"], e["actor"], e["details"]["reason"]),
                         ("failure", MANAGER, "bad_credentials"))

    def test_lockout_after_failures(self):
        for _ in range(config.LOCKOUT_FAILURES):
            self.staff_login(password="nope")
        self.assertEqual(self.staff_login().status_code, 429)
        self.assertEqual(self.last(event_type="auth.login")["details"]["reason"], "locked_out")

    def test_vulnerable_mode_has_no_lockout(self):
        self.mode("vulnerable")
        for _ in range(config.LOCKOUT_FAILURES + 3):
            self.staff_login(password="nope")
        self.assertEqual(self.staff_login().status_code, 302)

    def frozen(self, page):
        return ("Too many failed attempts" in page and
                re.search(r'<fieldset class="sign-in" disabled>', page) is not None and
                "lockout.js" in page)

    def test_form_freezes_on_the_failure_that_locks(self):
        for _ in range(config.LOCKOUT_FAILURES - 1):
            page = self.staff_login(password="nope").get_data(as_text=True)
            self.assertFalse(self.frozen(page))
            self.assertIn("Wrong username or password.", page)
        resp = self.staff_login(password="nope")
        page = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 401)
        self.assertTrue(self.frozen(page))
        self.assertNotIn("Wrong username or password.", page)
        self.assertRegex(page, r'data-seconds="(29\d|300)"')
        self.assertRegex(page, r'class="countdown"[^>]*>[45]:\d\d<')

    def test_form_stays_frozen_when_reopened(self):
        for _ in range(config.LOCKOUT_FAILURES):
            self.staff_login(password="nope")
        self.assertTrue(self.frozen(self.fc.get("/staff/login").get_data(as_text=True)))

    def test_server_refuses_even_if_the_form_is_bypassed(self):
        for _ in range(config.LOCKOUT_FAILURES):
            self.staff_login(password="nope")
        resp = self.staff_login()                 # correct password, posted directly
        self.assertEqual(resp.status_code, 429)
        self.assertTrue(self.frozen(resp.get_data(as_text=True)))

    def test_countdown_reflects_when_failures_happened(self):
        four_min_ago = datetime.now(timezone.utc).timestamp() - 240
        for i in range(config.LOCKOUT_FAILURES):
            self.store.log(app="freshcart", portal="staff", event_type="auth.login",
                           outcome="failure", mode="secure", actor="someone",
                           src_ip="127.0.0.1", details={"reason": "bad_credentials"},
                           ts=datetime.fromtimestamp(four_min_ago + i, timezone.utc)
                           .isoformat(timespec="milliseconds"))
        page = self.fc.get("/staff/login").get_data(as_text=True)
        seconds = int(re.search(r'data-seconds="(\d+)"', page).group(1))
        self.assertTrue(55 <= seconds <= 61, seconds)

    def test_form_unfreezes_after_the_lock_expires(self):
        six_min_ago = datetime.now(timezone.utc).timestamp() - 360
        for i in range(config.LOCKOUT_FAILURES):
            self.store.log(app="freshcart", portal="staff", event_type="auth.login",
                           outcome="failure", mode="secure", actor=MANAGER,
                           src_ip="127.0.0.1", details={"reason": "bad_credentials"},
                           ts=datetime.fromtimestamp(six_min_ago + i, timezone.utc)
                           .isoformat(timespec="milliseconds"))
        self.assertFalse(self.frozen(self.fc.get("/staff/login").get_data(as_text=True)))
        self.assertEqual(self.staff_login().status_code, 302)

    def test_vulnerable_mode_never_freezes(self):
        self.mode("vulnerable")
        for _ in range(config.LOCKOUT_FAILURES + 1):
            page = self.staff_login(password="nope").get_data(as_text=True)
        self.assertFalse(self.frozen(page))
        self.assertFalse(self.frozen(self.fc.get("/staff/login").get_data(as_text=True)))

    def test_checkout_role_cannot_open_profiles_in_secure_mode(self):
        self.staff_login(CHECKOUT, CHECKOUT_PW)
        page = self.fc.get("/staff/members?q=a").get_data(as_text=True)
        self.assertNotIn("/staff/members/", page)           # no profile links shown
        self.assertEqual(self.fc.get("/staff/members/1").status_code, 403)
        e = self.last(event_type="member.view")
        self.assertEqual((e["outcome"], e["actor_role"], e["target"]),
                         ("denied", "checkout", "1"))

    def test_checkout_role_unchecked_in_vulnerable_mode(self):
        self.mode("vulnerable")
        self.staff_login(CHECKOUT, CHECKOUT_PW)
        self.assertEqual(self.fc.get("/staff/members/1").status_code, 200)

    def test_manager_profile_view_is_audited_and_minimised(self):
        self.staff_login()
        page = self.fc.get("/staff/members/3").get_data(as_text=True)
        self.assertNotIn("Date of birth", page)
        self.assertIn("•••• ", page)
        e = self.last(event_type="member.view")
        self.assertEqual((e["outcome"], e["actor"], e["target"]), ("success", MANAGER, "3"))

    def test_vulnerable_profile_shows_everything(self):
        self.mode("vulnerable")
        self.staff_login()
        page = self.fc.get("/staff/members/3").get_data(as_text=True)
        self.assertIn("Date of birth", page)
        self.assertIn("Password plain", page)

    def test_search_results_mask_card_numbers(self):
        full = self.shop("SELECT card_number FROM members WHERE id=1")[0][0]
        surname = self.shop("SELECT last_name FROM members WHERE id=1")[0][0]
        self.staff_login()
        page = self.fc.get(f"/staff/members?q={surname}").get_data(as_text=True)
        self.assertNotIn(full, page)
        self.assertIn(f"•••• {full[-4:]}", page)
        self.mode("vulnerable")
        page = self.fc.get(f"/staff/members?q={surname}").get_data(as_text=True)
        self.assertIn(full, page)                     # the flaw stays in the vulnerable build

    def test_search_logged_with_placeholders(self):
        self.staff_login()
        self.fc.get("/staff/members?q=a")
        search = self.last(event_type="member.search")
        self.assertEqual(search["details"]["term"], "a")
        query = self.last(event_type="db.query")
        self.assertIn("?", query["details"]["sql"])
        self.assertTrue(0 < query["details"]["rows"] <= 20)

    def test_unknown_member_404(self):
        self.staff_login()
        self.assertEqual(self.fc.get("/staff/members/99999").status_code, 404)


# =========================================================================
class TestRewards(Lab):
    def test_login_works_in_both_modes(self):
        for m in ("secure", "vulnerable"):
            with self.subTest(mode=m):
                self.mode(m)
                self.assertEqual(self.member_login().status_code, 302)
                self.assertIn(b"Points balance", self.fc.get("/rewards").data)
                self.post(self.fc, "/rewards/logout", {}, page="/rewards")

    def test_every_demo_member_can_sign_in_and_sees_their_own_points(self):
        for email, password, points in DEMO_MEMBERS:
            with self.subTest(email=email):
                self.assertEqual(self.member_login(email, password).status_code, 302)
                page = self.fc.get("/rewards").get_data(as_text=True)
                self.assertIn(f"{points:,}", page)
                self.post(self.fc, "/rewards/logout", {}, page="/rewards")

    def test_secure_one_answer_for_all_failures(self):
        a = self.member_login(email="nobody@example.com").data
        b = self.member_login(password="wrong").data
        self.assertIn(b"Email or password is incorrect", a)
        self.assertIn(b"Email or password is incorrect", b)

    def test_vulnerable_reveals_which_emails_exist(self):
        self.mode("vulnerable")
        self.assertIn(b"no FreshCart Rewards account",
                      self.member_login(email="nobody@example.com").data)
        self.assertIn(b"Incorrect password", self.member_login(password="wrong").data)

    def test_lockout_counts_per_account_across_ips(self):
        for i in range(config.LOCKOUT_FAILURES):
            self.store.log(app="freshcart", portal="rewards", event_type="auth.login",
                           outcome="failure", mode="secure", actor=EMAIL,
                           src_ip=f"198.51.100.{i}", details={"reason": "bad_credentials"})
        self.assertEqual(self.member_login().status_code, 429)

    def test_rewards_form_freezes_with_countdown(self):
        for _ in range(config.LOCKOUT_FAILURES):
            resp = self.member_login(password="nope")
        page = resp.get_data(as_text=True)
        self.assertIn("Too many failed attempts", page)
        self.assertIn('<fieldset class="sign-in" disabled>', page)
        self.assertNotIn("Email or password is incorrect.", page)
        page = self.fc.get("/rewards/login").get_data(as_text=True)
        self.assertIn('<fieldset class="sign-in" disabled>', page)

    def test_redeem_deducts_and_is_logged(self):
        self.member_login()
        before = self.points()
        self.assertIn(b"Redeemed 2", self.redeem(2).data)
        self.assertEqual(self.points(), before - 2 * POINTS_PER_VOUCHER)
        e = self.last(event_type="rewards.redeem")
        self.assertEqual((e["outcome"], e["details"]["vouchers"]), ("success", 2))

    def test_secure_refuses_more_than_balance(self):
        self.member_login()
        self.set_points(1000)
        self.assertIn(b"enough points", self.redeem(1).data)
        self.assertEqual(self.points(), 1000)
        self.assertEqual(self.last(event_type="rewards.redeem")["outcome"], "denied")

    def test_secure_daily_cap(self):
        self.member_login()
        self.set_points(50000)
        self.redeem(DAILY_POINTS_CAP // POINTS_PER_VOUCHER)
        self.assertIn(b"daily redemption limit", self.redeem(1).data)

    def test_secure_daily_cap_holds_when_requests_arrive_together(self):
        db = self.dir / config.SHOP_DB_NAME
        self.set_points(DAILY_POINTS_CAP * 10)
        member_id = self.shop("SELECT id FROM members WHERE email=?", (EMAIL,))[0][0]
        for attempt in range(10):               # timing varies, so try more than once
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("DELETE FROM redemptions WHERE member_id=?", (member_id,))
                conn.commit()
            before, start, results = self.points(), threading.Barrier(8), []

            def redeem():
                start.wait()
                try:
                    redeem_secure(db, member_id, MAX_VOUCHERS_PER_REQUEST, "127.0.0.1")
                    results.append("ok")
                except RedeemRefused:
                    results.append("refused")
            threads = [threading.Thread(target=redeem) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            spent = self.shop("SELECT SUM(points) FROM redemptions WHERE member_id=?", (member_id,))[0][0]
            with self.subTest(attempt=attempt):
                self.assertEqual(len(results), 8)          # nobody got a database error
                self.assertEqual(spent, DAILY_POINTS_CAP)
                self.assertEqual(before - self.points(), spent)

    def test_secure_rejects_out_of_range(self):
        self.member_login()
        before = self.points()
        for n in (0, 50, -1):
            with self.subTest(vouchers=n):
                self.assertIn(b"Choose between 1 and", self.redeem(n).data)
        self.assertEqual(self.points(), before)

    def test_vulnerable_trusts_the_browser(self):
        self.mode("vulnerable")
        self.member_login()
        self.redeem(50)
        self.assertLess(self.points(), 0)

    def test_redeem_requires_csrf_in_secure_mode(self):
        self.member_login()
        before = self.points()
        resp = self.fc.post("/rewards/redeem", data={"vouchers": "1"})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.points(), before)


# =========================================================================
class TestEventLog(Lab):
    def test_secure_mode_never_logs_passwords(self):
        self.staff_login()
        self.member_login()
        dump = (self.dir / config.EVENTS_FILE_NAME).read_text()
        self.assertNotIn(MANAGER_PW, dump)
        self.assertNotIn(MEMBER_PW, dump)

    def test_vulnerable_mode_leaks_password_into_query_log(self):
        self.mode("vulnerable")
        self.staff_login()
        sql = self.events(event_type="db.query")[-1]["details"]["sql"]
        self.assertIn(MANAGER_PW, sql)                    # documents the flaw

    def test_jsonl_mirrors_database(self):
        self.staff_login()
        lines = (self.dir / config.EVENTS_FILE_NAME).read_text().splitlines()
        rows, total = self.store.events(limit=1)
        self.assertEqual(len(lines), total)
        self.assertEqual(json.loads(lines[-1])["id"], rows[0]["id"])

    def test_events_carry_request_and_session_ids(self):
        self.staff_login()
        e = self.last(event_type="auth.login")
        self.assertRegex(e["request_id"], r"^[0-9a-f]{12}$")
        self.assertRegex(e["session_id"], r"^[0-9a-f]{12}$")
        self.assertEqual(e["src_ip"], "127.0.0.1")

    def test_shop_and_security_data_are_separate_files(self):
        with closing(sqlite3.connect(self.dir / config.SHOP_DB_NAME)) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        self.assertNotIn("events", tables)
        self.assertNotIn("soc_users", tables)


# =========================================================================
class TestSocConsole(Lab):
    def test_pages_require_analyst_login(self):
        for path in ("/", "/events", "/audit", "/alerts", "/events/export.jsonl"):
            with self.subTest(path=path):
                resp = self.soc.get(path)
                self.assertEqual(resp.status_code, 302)
                self.assertIn("/login", resp.headers["Location"])

    def test_staff_accounts_cannot_sign_in_to_soc(self):
        self.assertEqual(self.analyst_login(MANAGER, MANAGER_PW).status_code, 401)

    def test_analyst_login_audited(self):
        self.assertEqual(self.analyst_login().status_code, 302)
        e = self.last(portal="soc", event_type="auth.login")
        self.assertEqual((e["app"], e["outcome"], e["actor"]), ("soc", "success", ANALYST))

    def test_soc_login_locks_out(self):
        for _ in range(config.LOCKOUT_FAILURES):
            self.analyst_login(password="nope")
        self.assertEqual(self.analyst_login().status_code, 429)

    def test_soc_always_hardened_even_in_vulnerable_mode(self):
        self.mode("vulnerable")
        resp = self.soc.get("/login")
        self.assertIn("Content-Security-Policy", resp.headers)
        self.assertEqual(self.soc.post("/login", data={"username": ANALYST,
                                                       "password": ANALYST_PW}).status_code, 400)

    def test_overview_events_and_filters(self):
        self.staff_login(password="nope")
        self.analyst_login()
        page = self.soc.get("/").get_data(as_text=True)
        self.assertIn("Failed logins by source", page)
        page = self.soc.get("/events?event_type=auth.login&outcome=failure&portal=staff")
        self.assertIn(b"bad_credentials", page.data)
        page = self.soc.get("/events?q=bad_credentials").get_data(as_text=True)
        self.assertIn(MANAGER, page)

    def test_session_timeline(self):
        self.staff_login()
        self.fc.get("/staff/members?q=a")
        sid = self.last(event_type="member.search")["session_id"]
        self.analyst_login()
        page = self.soc.get(f"/sessions/{sid}").get_data(as_text=True)
        self.assertIn("member.search", page)
        self.assertIn("Signed in from earlier session", page)
        self.assertEqual(self.soc.get("/sessions/doesnotexist").status_code, 404)

    def test_record_access_audit_page(self):
        self.staff_login()
        self.fc.get("/staff/members/2")
        self.analyst_login()
        page = self.soc.get("/audit").get_data(as_text=True)
        self.assertIn(MANAGER, page)
        self.assertIn("member.view", page)

    def test_export_jsonl_filtered_and_audited(self):
        self.staff_login(password="nope")
        self.analyst_login()
        resp = self.soc.get("/events/export.jsonl?event_type=auth.login&portal=staff")
        lines = [json.loads(x) for x in resp.get_data(as_text=True).splitlines()]
        self.assertTrue(lines)
        self.assertTrue(all(e["event_type"] == "auth.login" and e["portal"] == "staff"
                            for e in lines))
        self.assertEqual(self.last(event_type="soc.export")["actor"], ANALYST)

    def test_alerts_page_empty_state(self):
        self.analyst_login()
        self.assertIn(b"No open alerts", self.soc.get("/alerts").data)

    def test_login_redirect_only_to_local_paths(self):
        tok = token(self.soc.get("/login"))
        resp = self.soc.post("/login?next=//evil.example/x", data={
            "username": ANALYST, "password": ANALYST_PW, "csrf_token": tok})
        self.assertEqual(resp.headers["Location"], "/")


if __name__ == "__main__":
    unittest.main()


# =========================================================================
class TestContainment(Lab):
    def block(self, kind, value="", reason="Contained during test", next_path=None):
        data = {"kind": kind, "value": value, "reason": reason}
        if next_path:
            data["next"] = next_path
        return self.post(self.soc, "/response/block", data, page="/response")

    def test_response_page_requires_analyst(self):
        resp = self.soc.get("/response")
        self.assertIn("/login", resp.headers["Location"])
        self.assertEqual(self.soc.post("/response/block", data={"kind": "ip"}).status_code, 302)

    def test_block_needs_reason_and_csrf(self):
        self.analyst_login()
        self.block("ip", "127.0.0.1", reason="")
        self.assertEqual(self.store.blocks(), [])
        resp = self.soc.post("/response/block", data={"kind": "ip", "value": "127.0.0.1",
                                                      "reason": "x"})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.store.blocks(), [])

    def test_session_block_stops_attacker_mid_attack_in_vulnerable_mode(self):
        self.mode("vulnerable")
        self.staff_login()
        self.assertEqual(self.fc.get("/staff/members/1").status_code, 200)   # attack working
        sid = self.last(event_type="member.view")["session_id"]
        self.analyst_login()
        self.block("session", sid)
        resp = self.fc.get("/staff/members/2")                               # next step fails
        self.assertEqual(resp.status_code, 403)
        self.assertIn(b"Access blocked", resp.data)
        self.assertEqual(self.fc.get("/staff/members").status_code, 403)     # cookie stays blocked
        first, second = self.events(event_type="security.blocked")
        self.assertEqual((first["outcome"], first["details"]["kind"], first["actor"]),
                         ("denied", "session", MANAGER))
        self.assertIsNone(second["actor"])                                # already signed out

    def test_ip_block_refuses_everything_but_soc_keeps_working(self):
        self.analyst_login()
        self.block("ip", "127.0.0.1")
        self.assertEqual(self.fc.get("/").status_code, 403)
        self.assertEqual(self.fc_app.test_client().get("/rewards/login").status_code, 403)
        css = self.fc.get("/static/style.css")
        self.assertEqual(css.status_code, 200)
        css.close()
        self.assertEqual(self.soc.get("/response").status_code, 200)

    def test_staff_account_lock_signs_out_and_refuses_login(self):
        self.mode("vulnerable")
        self.staff_login()
        self.analyst_login()
        self.block("staff_account", MANAGER)
        self.assertEqual(self.fc.get("/staff/members").status_code, 403)
        fresh = self.fc_app.test_client()
        resp = fresh.post("/staff/login", data={"username": MANAGER, "password": MANAGER_PW})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self.last(event_type="auth.login")["details"]["reason"], "account_locked")

    def test_member_account_lock(self):
        self.member_login()
        self.analyst_login()
        self.block("member_account", EMAIL.upper())                 # case doesn't matter
        self.assertEqual(self.fc.get("/rewards").status_code, 403)
        self.assertEqual(self.member_login().status_code, 403)

    def test_lockdown_freezes_redemptions_in_vulnerable_mode(self):
        self.mode("vulnerable")
        self.member_login()
        before = self.points()
        self.analyst_login()
        self.block("redemptions")
        page = self.redeem(3).get_data(as_text=True)
        self.assertIn("Redemptions are paused", page)
        self.assertEqual(self.points(), before)
        self.assertEqual(self.last(event_type="rewards.redeem")["details"]["reason"],
                         "redemptions_frozen")
        self.assertIn(b"Lockdown active", self.soc.get("/").data)

    def test_lift_restores_access_and_both_actions_are_audited(self):
        self.analyst_login()
        self.block("ip", "127.0.0.1")
        block_id = self.store.blocks()[0]["id"]
        self.assertEqual(self.fc.get("/").status_code, 403)
        self.post(self.soc, f"/response/lift/{block_id}", {}, page="/response")
        self.assertEqual(self.fc.get("/").status_code, 200)
        actions = [(e["event_type"], e["actor"]) for e in self.events(app="soc")
                   if e["event_type"].startswith("response.")]
        self.assertEqual(actions, [("response.block", ANALYST), ("response.lift", ANALYST)])
        lifted = self.store.blocks(active=False)[0]
        self.assertEqual(lifted["lifted_by"], ANALYST)

    def test_duplicate_block_is_reused(self):
        self.analyst_login()
        self.block("ip", "10.0.0.5")
        self.block("ip", "10.0.0.5")
        self.assertEqual(len(self.store.blocks()), 1)

    def test_session_page_offers_containment_and_shows_blocked(self):
        self.mode("vulnerable")
        self.staff_login()
        self.fc.get("/staff/members?q=a")
        sid = self.last(event_type="member.search")["session_id"]
        self.analyst_login()
        page = self.soc.get(f"/sessions/{sid}").get_data(as_text=True)
        self.assertIn(f"Block session {sid}", page)
        self.assertIn(f"Lock staff account {MANAGER}", page)
        self.assertIn("Block IP 127.0.0.1", page)
        self.block("session", sid, next_path=f"/sessions/{sid}")
        page = self.soc.get(f"/sessions/{sid}").get_data(as_text=True)
        self.assertIn(f"session {sid}: blocked", page)

    def test_redirect_after_block_stays_local(self):
        self.analyst_login()
        resp = self.block("ip", "10.0.0.9", next_path="//evil.example/")
        self.assertEqual(resp.headers["Location"], "/response")

    def test_reset_clears_blocks(self):
        self.store.add_block("ip", "127.0.0.1", "test", "analyst")
        self.store.clear_events()
        self.assertEqual(self.store.blocks(), [])
