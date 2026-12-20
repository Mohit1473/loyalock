"""Labelled incident scenarios for validating detection.

Each scenario produces the security events an incident would leave in
FreshCart's log: synthetic records built in memory, never sent to FreshCart and
never written to the SOC's log. They give the validation step known incidents
to measure recall against, alongside fresh normal traffic for false positives.

Every type comes in an obvious and a subtle form. The subtle forms stay under
the rule thresholds on purpose: they show what the rules miss and whether the
model picks up the slack.

Sources use 198.18.0.0/15, a range reserved for network testing, so they never
collide with the documentation ranges used for normal shoppers. Insiders use
their own store's address range, as a real insider would.
"""
import secrets
from datetime import timedelta, timezone

from .data import POINTS_PER_VOUCHER, VOUCHER_VALUE

SCRIPT_AGENT = "python-requests/2.32.3"
STAFF_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 FreshCart-Store-PC"
PHONE_AGENT = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148 Safari/604.1"

# name: (title, what it represents)
TYPES = {
    "credential_stuffing": ("Credential stuffing",
                            "Leaked emails tried one after another from one source."),
    "password_guessing": ("Password guessing", "Many passwords tried against one account."),
    "bulk_record_access": ("Bulk record access",
                           "A manager opens far more member profiles than the job needs."),
    "search_scraping": ("Search scraping",
                        "Member search run over and over to harvest the member list."),
    "role_probing": ("Role probing", "A checkout account keeps trying to open profiles."),
    "injection_probing": ("Injection probing",
                          "Search input that keeps breaking the database query."),
    "points_fraud": ("Points fraud", "An account drains points through repeated redemptions."),
    "night_access": ("After-hours access", "Staff records opened in the middle of the night."),
    "account_takeover": ("Account takeover",
                         "A few failed sign-ins, then a full-balance redemption."),
}


class ScenarioBuilder:
    def __init__(self, sim, rng):
        """sim: a simulate.Simulator, for the shop's real staff, members and surnames."""
        self.sim, self.rng = sim, rng
        self.managers = [s for s in sim.staff if s[1] in ("admin", "store_manager")]
        self.checkout = [s for s in sim.staff if s[1] == "checkout"] or sim.staff
        self.count = 0

    # ---- helpers ------------------------------------------------------------
    def _ip(self):
        self.count += 1
        n = self.count
        return f"198.18.{n // 250}.{n % 250 + 1}"

    def _insider_ip(self, store_id):
        self.count += 1
        return f"10.20.{store_id}.{200 + self.count % 50}"

    def _event(self, out, label, ts, portal, kind, outcome, actor=None, role=None, ip=None,
               sid=None, agent=None, target=None, **details):
        out.append(dict(ts=ts.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
                        app="freshcart", portal=portal, event_type=kind, outcome=outcome,
                        mode="secure", request_id=secrets.token_hex(6), session_id=sid,
                        actor=actor, actor_role=role, src_ip=ip, user_agent=agent,
                        target=None if target is None else str(target),
                        details={**details, "scenario": label}))

    def _gap(self, low, high):
        return timedelta(seconds=self.rng.uniform(low, high))

    def _login(self, out, label, t, portal, actor, role, ip, agent, previous=None):
        sid = secrets.token_hex(6)
        self._event(out, label, t, portal, "auth.login", "success", actor, role, ip, sid, agent,
                    reason="ok", previous_session=previous)
        return sid

    def _search(self, out, label, t, actor, role, ip, sid, agent, term=None):
        term = term or self.rng.choice(self.sim.surnames)
        hits = [i for i, last in self.sim.members if last == term][:20]
        self._event(out, label, t, "staff", "member.search", "success", actor, role, ip, sid,
                    agent, term=term, results=len(hits), member_ids=hits)

    # ---- scenarios ------------------------------------------------------------
    def build(self, kind, start, subtle):
        """Events for one incident starting at `start` (an aware datetime)."""
        out, label = [], f"{kind}{':subtle' if subtle else ''}"
        getattr(self, kind)(out, label, start, subtle)
        return out

    def credential_stuffing(self, out, label, t, subtle):
        rng, ip = self.rng, self._ip()
        want = rng.randint(4, 6) if subtle else rng.randint(8, 40)
        accounts = rng.sample(self.sim.app_members, min(want, len(self.sim.app_members)))
        for _, email in accounts:
            t += self._gap(200, 480) if subtle else self._gap(1, 6)
            self._event(out, label, t, "rewards", "auth.login", "failure", email, None, ip,
                        None, SCRIPT_AGENT, reason="bad_credentials")

    def password_guessing(self, out, label, t, subtle):
        rng = self.rng
        if rng.random() < 0.5:
            portal, account, ip = "staff", rng.choice(self.sim.staff)[0], self._ip()
        else:
            portal, account, ip = "rewards", rng.choice(self.sim.app_members)[1], self._ip()
        sid = secrets.token_hex(6)
        for _ in range(rng.randint(4, 6) if subtle else rng.randint(8, 30)):
            t += self._gap(120, 400) if subtle else self._gap(2, 15)
            self._event(out, label, t, portal, "auth.login", "failure", account, None, ip, sid,
                        SCRIPT_AGENT, reason="bad_credentials")

    def bulk_record_access(self, out, label, t, subtle):
        rng = self.rng
        user, role, store_id = rng.choice(self.managers)
        ip = self._insider_ip(store_id)
        sid = self._login(out, label, t, "staff", user, role, ip, STAFF_AGENT)
        want = rng.randint(8, 14) if subtle else rng.randint(20, 60)
        ids = rng.sample([i for i, _ in self.sim.members], min(want, len(self.sim.members)))
        for member in ids:
            t += self._gap(120, 200) if subtle else self._gap(5, 30)
            if rng.random() < 0.3:
                self._search(out, label, t, user, role, ip, sid, STAFF_AGENT)
            self._event(out, label, t, "staff", "member.view", "success", user, role, ip, sid,
                        STAFF_AGENT, target=member, fields=8)

    def search_scraping(self, out, label, t, subtle):
        rng = self.rng
        user, role, store_id = rng.choice(self.sim.staff)
        ip = self._insider_ip(store_id)
        sid = self._login(out, label, t, "staff", user, role, ip, STAFF_AGENT)
        for term in rng.sample(self.sim.surnames, min(len(self.sim.surnames),
                               rng.randint(20, 28) if subtle else rng.randint(30, 90))):
            t += self._gap(60, 110) if subtle else self._gap(3, 20)
            self._search(out, label, t, user, role, ip, sid, STAFF_AGENT, term)

    def role_probing(self, out, label, t, subtle):
        rng = self.rng
        user, role, store_id = rng.choice(self.checkout)
        ip = self._insider_ip(store_id)
        sid = self._login(out, label, t, "staff", user, role, ip, STAFF_AGENT)
        for _ in range(2 if subtle else rng.randint(3, 12)):
            t += self._gap(400, 900) if subtle else self._gap(5, 60)
            self._search(out, label, t, user, role, ip, sid, STAFF_AGENT)
            t += self._gap(3, 20)
            self._event(out, label, t, "staff", "member.view", "denied", user, role, ip, sid,
                        STAFF_AGENT, target=rng.choice(self.sim.members)[0],
                        reason="role_not_permitted")

    def injection_probing(self, out, label, t, subtle):
        rng = self.rng
        user, role, store_id = rng.choice(self.managers)
        ip = self._insider_ip(store_id) if rng.random() < 0.5 else self._ip()
        sid = self._login(out, label, t, "staff", user, role, ip, STAFF_AGENT)
        for _ in range(1 if subtle else rng.randint(3, 12)):
            t += self._gap(20, 90)
            # The log records that a search broke the query, not what was typed.
            self._event(out, label, t, "staff", "db.query", "error", user, role, ip, sid,
                        STAFF_AGENT, error="syntax error")
            self._event(out, label, t, "staff", "member.search", "error", user, role, ip, sid,
                        STAFF_AGENT, term="(withheld)", results=0, member_ids=[])

    def points_fraud(self, out, label, t, subtle):
        rng = self.rng
        member_id, email = rng.choice(self.sim.app_members)
        ip = self._ip()
        sid = self._login(out, label, t, "rewards", email, "member", ip, PHONE_AGENT)
        for _ in range(2 if subtle else rng.randint(3, 8)):
            t += self._gap(20, 120)
            vouchers = 3 if subtle else rng.randint(2, 5)
            self._event(out, label, t, "rewards", "rewards.redeem", "success", email, "member",
                        ip, sid, PHONE_AGENT, target=member_id, vouchers=vouchers,
                        points=vouchers * POINTS_PER_VOUCHER, value=vouchers * VOUCHER_VALUE)

    def night_access(self, out, label, t, subtle):
        rng = self.rng
        user, role, store_id = rng.choice(self.managers)
        ip = self._insider_ip(store_id)
        t = t.replace(hour=rng.randint(1, 4))
        sid = self._login(out, label, t, "staff", user, role, ip, STAFF_AGENT)
        for member in rng.sample([i for i, _ in self.sim.members],
                                 rng.randint(2, 4) if subtle else rng.randint(5, 10)):
            t += self._gap(30, 240)
            self._search(out, label, t, user, role, ip, sid, STAFF_AGENT)
            self._event(out, label, t + self._gap(5, 20), "staff", "member.view", "success",
                        user, role, ip, sid, STAFF_AGENT, target=member, fields=8)

    def account_takeover(self, out, label, t, subtle):
        rng = self.rng
        member_id, email = rng.choice(self.sim.app_members)
        ip, sid = self._ip(), secrets.token_hex(6)
        for _ in range(2 if subtle else rng.randint(3, 5)):
            t += self._gap(5, 40)
            self._event(out, label, t, "rewards", "auth.login", "failure", email, None, ip, sid,
                        PHONE_AGENT, reason="bad_credentials")
        t += self._gap(5, 40)
        sid = self._login(out, label, t, "rewards", email, "member", ip, PHONE_AGENT, sid)
        t += self._gap(5, 30)
        vouchers = rng.randint(3, 5)
        self._event(out, label, t, "rewards", "rewards.redeem", "success", email, "member", ip,
                    sid, PHONE_AGENT, target=member_id, vouchers=vouchers,
                    points=vouchers * POINTS_PER_VOUCHER, value=vouchers * VOUCHER_VALUE)
