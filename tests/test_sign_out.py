"""Tests that a copied session cookie stops working once its owner signs out."""
from tests.test_lab import Lab, setUpModule, tearDownModule  # noqa: F401


class TestSignOut(Lab):
    def copied_cookie(self, app, client, name):
        """Another browser holding a copy of this client's session cookie."""
        thief = app.test_client()
        thief.set_cookie(name, client.get_cookie(name).value)
        return thief

    def test_copied_cookies_stop_working_after_sign_out(self):
        shop, console = (self.fc_app, self.fc, "freshcart_session"), (self.soc_app, self.soc, "soc_session")
        for sign_in, (app, client, cookie), page, sign_out in (
                (self.member_login, shop, "/rewards", "/rewards/logout"),
                (self.staff_login, shop, "/staff/members", "/staff/logout"),
                (self.analyst_login, console, "/events", "/logout")):
            with self.subTest(page=page):
                sign_in()
                thief = self.copied_cookie(app, client, cookie)
                self.assertEqual(thief.get(page).status_code, 200)       # stolen while signed in
                self.post(client, sign_out, {}, page=page)
                self.assertEqual(thief.get(page).status_code, 302)       # sent to the sign-in page
                self.assertEqual(client.get(page).status_code, 302)

    def test_signing_in_again_ends_the_earlier_session(self):
        self.member_login()
        thief = self.copied_cookie(self.fc_app, self.fc, "freshcart_session")
        self.member_login()
        self.assertEqual(thief.get("/rewards").status_code, 302)
        self.assertEqual(self.fc.get("/rewards").status_code, 200)

    def test_other_devices_stay_signed_in(self):
        self.member_login()
        phone = self.fc_app.test_client()
        first, self.fc = self.fc, phone
        self.member_login()
        self.post(first, "/rewards/logout", {}, page="/rewards")
        self.assertEqual(phone.get("/rewards").status_code, 200)
