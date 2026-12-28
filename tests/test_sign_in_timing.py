"""Tests that a sign-in does the same slow work whether or not the account exists."""
from unittest import mock

from loyalock import config, passwords, queries
from tests.test_lab import ANALYST, EMAIL, MANAGER, Lab, setUpModule, tearDownModule  # noqa: F401


class TestSignInTiming(Lab):
    def test_unknown_accounts_get_a_password_check_too(self):
        # Counts the slow step instead of timing it, so a busy computer can't fail the test
        db = self.dir / config.SHOP_DB_NAME
        sign_ins = {
            "rewards": (lambda name: queries.rewards_login_secure(db, name, "wrong"), EMAIL),
            "staff": (lambda name: queries.staff_login_secure(db, name, "wrong"), MANAGER),
            "console": (lambda name: self.store.check_analyst(name, "wrong"), ANALYST),
        }
        for portal, (sign_in, real) in sign_ins.items():
            for name in (real, "nobody@example.com"):
                with self.subTest(portal=portal, name=name), \
                        mock.patch.object(passwords, "check_password_hash", return_value=False) as check:
                    sign_in(name)
                    self.assertEqual(check.call_count, 1)

    def test_an_unknown_account_never_signs_in(self):
        with mock.patch.object(passwords, "check_password_hash", return_value=True):
            self.assertFalse(passwords.password_matches(None, "anything"))
