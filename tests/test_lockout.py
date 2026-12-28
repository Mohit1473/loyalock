"""Tests for the secure build's sign-in lockout."""
import os
import threading
from unittest import mock

import freshcart
from loyalock import config
from tests.test_lab import ANALYST, EMAIL, MANAGER, MEMBER_PW, Lab, setUpModule, tearDownModule, token  # noqa: F401


class TestAccountLockout(Lab):
    def sign_in_from(self, app, ip, email, password):
        """One sign-in from a given address, so the per-address lockout stays out of the way."""
        client, source = app.test_client(), {"REMOTE_ADDR": ip}
        page = client.get("/rewards/login", environ_base=source)
        return client.post("/rewards/login", environ_base=source, data={
            "email": email, "password": password, "csrf_token": token(page)}).status_code

    def test_changing_the_spelling_does_not_avoid_the_lockout(self):
        with mock.patch.dict(os.environ, {"LOYALOCK_TRUSTED_NETS": "127.0.0.0/8"}):
            app = freshcart.create_app(self.dir)
        spellings = [EMAIL, EMAIL.upper(), EMAIL.title(), f" {EMAIL}", f"{EMAIL.upper()} "]
        codes = [self.sign_in_from(app, f"127.0.1.{i}", spelling, "wrong")
                 for i, spelling in enumerate(spellings, 1)]
        self.assertEqual(codes, [401] * 5)
        # A sixth spelling, with the right password, is refused because the account is locked
        self.assertEqual(self.sign_in_from(app, "127.0.1.6", EMAIL.swapcase(), MEMBER_PW), 429)

    def test_any_spelling_still_signs_in(self):
        for spelling in (EMAIL.upper(), f" {EMAIL} "):
            with self.subTest(spelling=spelling):
                self.assertEqual(self.member_login(email=spelling).status_code, 302)


class TestManySignInsAtOnce(Lab):
    def guesses_checked(self, app, path, field):
        """Send 20 wrong passwords at the same moment. Returns how many were really checked."""
        start, codes = threading.Barrier(20), []

        def guess(n):
            client = app.test_client()
            csrf = token(client.get(path))
            start.wait()
            codes.append(client.post(path, data={
                field[0]: field[1], "password": f"wrong-{n}", "csrf_token": csrf}).status_code)
        threads = [threading.Thread(target=guess, args=(n,)) for n in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(codes.count(401) + codes.count(429), 20)
        return codes.count(401)

    def test_a_burst_of_guesses_cannot_pass_the_lockout(self):
        for app, path, field in ((self.fc_app, "/rewards/login", ("email", EMAIL)),
                                 (self.fc_app, "/staff/login", ("username", MANAGER)),
                                 (self.soc_app, "/login", ("username", ANALYST))):
            with self.subTest(path=path):
                self.assertEqual(self.guesses_checked(app, path, field), config.LOCKOUT_FAILURES)

    def test_a_slot_is_given_back_after_a_good_sign_in(self):
        for _ in range(config.LOCKOUT_FAILURES + 2):
            self.assertEqual(self.member_login().status_code, 302)
