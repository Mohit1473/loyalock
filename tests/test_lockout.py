"""Tests for the secure build's sign-in lockout."""
import os
from unittest import mock

import freshcart
from tests.test_lab import EMAIL, MEMBER_PW, Lab, setUpModule, tearDownModule, token  # noqa: F401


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
