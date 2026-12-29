"""Tests that a sign-in link to the SOC console can't send the analyst to another site."""
from tests.test_lab import ANALYST, ANALYST_PW, Lab, setUpModule, tearDownModule, token  # noqa: F401


class TestConsoleRedirect(Lab):
    def sign_in_with(self, target):
        """Sign in from a link with ?next=target. Returns where the console sends you."""
        client = self.soc_app.test_client()
        page = client.get("/login", query_string={"next": target})
        reply = client.post("/login", query_string={"next": target}, data={
            "username": ANALYST, "password": ANALYST_PW, "csrf_token": token(page)})
        self.assertEqual(reply.status_code, 302)
        return reply.headers["Location"]

    def test_links_to_other_sites_go_to_the_overview(self):
        for target in ("https://evil.example", "//evil.example", "/\\evil.example",
                       "/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "\t//evil.example"):
            with self.subTest(target=target):
                self.assertEqual(self.sign_in_with(target), "/")

    def test_links_inside_the_console_still_work(self):
        for target in ("/events", "/alerts?view=open", "/"):
            with self.subTest(target=target):
                self.assertEqual(self.sign_in_with(target), target)
