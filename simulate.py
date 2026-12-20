"""Generate a baseline of normal FreshCart activity.

    python simulate.py              7 days of normal staff and shopper behaviour
    python simulate.py --days 14    a longer baseline

Writes ordinary security events (staff logins and member look-ups, shoppers
checking and redeeming points) spread over past days, from realistic store and
home addresses. Normal is deliberately a little messy, as it is in real life: a
mistyped password or two, a manager's busy hour, an early shift, a checkout
clerk following an old link to a profile, a household sharing one connection,
a shopper cashing in several vouchers at once, and the odd late-night visit. Every event goes
through the detection rules, so the run doubles as a false-positive check:
normal behaviour should raise no alerts.

It only writes security events (marked simulated) and never changes FreshCart's
shop data. Addresses come from ranges reserved for documentation, so none is a
real network.
"""
import argparse
import random
import secrets
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from loyalock import config
from loyalock.data import DEMO_MEMBERS, POINTS_PER_VOUCHER, VOUCHER_VALUE
from loyalock.queries import DAILY_POINTS_CAP, MAX_VOUCHERS_PER_REQUEST
from loyalock.security_store import SecurityStore

TZ = ZoneInfo(config.DISPLAY_TZ)
STAFF_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 FreshCart-Store-PC"
MEMBER_AGENTS = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 8) Chrome/131.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Safari/605.1.15",
]
SEARCH_SQL = ("SELECT id, card_number, first_name, last_name, email, suburb, state, points "
              "FROM members WHERE last_name LIKE ? ORDER BY last_name LIMIT 20")
STAFF_LOGIN_SQL = "SELECT id, username, role, store_id, password_hash FROM staff WHERE username = ?"
MEMBER_LOGIN_SQL = ("SELECT id, email, first_name, password_hash FROM members "
                    "WHERE has_app = 1 AND email = ?")
VIEW_SQL = ("SELECT id, first_name, last_name, suburb, state, points, substr(joined, 1, 10) "
            "AS joined, '•••• ' || substr(card_number, -4) AS card_number FROM members WHERE id = ?")
ACCOUNT_SQL = "SELECT id, first_name, card_number, points FROM members WHERE id = ?"
REDEEM_SQL = "UPDATE members SET points = points - ? WHERE id = ? AND points >= ?"


class Simulator:
    def __init__(self, store, shop_db, days, seed):
        self.store, self.rng, self.days = store, random.Random(seed), days  # nosec B311  # test data
        self.events = []
        canaries = set(store.get_json("canary_members", []))
        honey = {h.lower() for h in store.get_json("honey_accounts", [])}
        demo = {email for email, _, _ in DEMO_MEMBERS}
        with closing(sqlite3.connect(shop_db)) as conn:
            self.staff = conn.execute("SELECT username, role, store_id FROM staff").fetchall()
            rows = conn.execute("SELECT id, last_name, email, has_app FROM members").fetchall()
        self.members = [(i, last) for i, last, _, _ in rows if i not in canaries]
        self.surnames = sorted({last for _, last in self.members})
        # Shoppers who use the app (not the demo or honey accounts, which stay untouched)
        self.app_members = [(i, email) for i, _, email, has_app in rows
                            if has_app and email.lower() not in honey and email not in demo
                            and i not in canaries]
        self.home_ips = [f"{net}.{n}" for net in ("203.0.113", "198.51.100", "192.0.2")
                         for n in range(2, 250)]
        self.redeemed = {}            # member_id -> [(time, points)], to honour the daily cap

    # ---- building events ----------------------------------------------------
    def add(self, ts, portal, event_type, outcome, actor=None, role=None, ip=None, sid=None,
            agent=None, target=None, **details):
        self.events.append(dict(
            ts=ts.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
            app="freshcart", portal=portal, event_type=event_type, outcome=outcome,
            mode="secure", request_id=secrets.token_hex(6), session_id=sid, actor=actor,
            actor_role=role, src_ip=ip, user_agent=agent, target=target,
            details={**details, "simulated": True}))

    def query(self, ts, portal, sql, params, rows, actor, role, ip, sid, agent):
        self.add(ts, portal, "db.query", "success", actor, role, ip, sid, agent, sql=sql,
                 params=params, rows=rows, duration_ms=round(self.rng.uniform(0.1, 2.5), 3),
                 error=None)

    def staff_day(self, day):
        rng = self.rng
        for username, role, store_id in self.staff:
            if rng.random() < 0.15:                      # day off
                continue
            ip = f"10.20.{store_id}.{rng.randint(10, 60)}"
            sid = secrets.token_hex(6)
            early = rng.random() < 0.05                  # early shift: stock and prep
            t = day.replace(hour=5 if early else rng.randint(7, 9), minute=rng.randint(0, 59))
            mistypes = 0
            if rng.random() < 0.05:                      # mistyped password, once or twice
                mistypes = 2 if rng.random() < 0.3 else 1
            for _ in range(mistypes):
                self.query(t, "staff", STAFF_LOGIN_SQL, [username], 1, None, None, ip, sid,
                           STAFF_AGENT)
                self.add(t, "staff", "auth.login", "failure", username, None, ip, sid,
                         STAFF_AGENT, reason="bad_credentials")
                t += timedelta(seconds=rng.randint(8, 40))
            self.query(t, "staff", STAFF_LOGIN_SQL, [username], 1, None, None, ip, sid,
                       STAFF_AGENT)
            old, sid = sid, secrets.token_hex(6)         # secure mode rotates the session
            self.add(t, "staff", "auth.login", "success", username, role, ip, sid, STAFF_AGENT,
                     reason="ok", previous_session=old)
            can_open = role in ("admin", "store_manager")
            busy = can_open and rng.random() < 0.1         # e.g. sorting out complaints
            if not can_open and rng.random() < 0.05:       # clicked an old link to a profile
                t2 = t + timedelta(minutes=rng.randint(5, 120))
                member = rng.choice(self.members)[0]
                self.add(t2, "staff", "member.view", "denied", username, role, ip, sid,
                         STAFF_AGENT, target=member, reason="role_not_permitted")
            if busy:
                tb = t + timedelta(minutes=rng.randint(20, 200))
                for member in rng.sample([i for i, _ in self.members], rng.randint(5, 9)):
                    tb += timedelta(seconds=rng.randint(60, 400))
                    surname = next(last for i, last in self.members if i == member)
                    hits = [i for i, last in self.members if last == surname][:20]
                    self.add(tb, "staff", "member.search", "success", username, role, ip, sid,
                             STAFF_AGENT, term=surname, results=len(hits), member_ids=hits)
                    self.query(tb, "staff", VIEW_SQL, [member], 1, username, role, ip, sid,
                               STAFF_AGENT)
                    self.add(tb + timedelta(seconds=rng.randint(5, 40)), "staff",
                             "member.view", "success", username, role, ip, sid, STAFF_AGENT,
                             target=member, fields=8)
            for _ in range(rng.randint(3, 18)):
                t += timedelta(minutes=rng.randint(4, 35))
                surname = rng.choice(self.surnames)
                hits = [i for i, last in self.members if last == surname][:20]
                self.query(t, "staff", SEARCH_SQL, [f"%{surname}%"], len(hits), username, role,
                           ip, sid, STAFF_AGENT)
                self.add(t, "staff", "member.search", "success", username, role, ip, sid,
                         STAFF_AGENT, term=surname, results=len(hits), member_ids=hits)
                if can_open and hits and rng.random() < 0.35:
                    member = rng.choice(hits)
                    t += timedelta(seconds=rng.randint(5, 60))
                    self.query(t, "staff", VIEW_SQL, [member], 1, username, role, ip, sid,
                               STAFF_AGENT)
                    self.add(t, "staff", "member.view", "success", username, role, ip, sid,
                             STAFF_AGENT, target=member, fields=8)
            t += timedelta(minutes=rng.randint(10, 90))
            self.add(t, "staff", "auth.logout", "success", username, role, ip, sid, STAFF_AGENT)

    def member_day(self, day):
        rng = self.rng
        household = None                                 # (ip, hour) shared by two members
        for member_id, email in rng.sample(self.app_members,
                                           min(len(self.app_members), rng.randint(20, 40))):
            ip, agent = rng.choice(self.home_ips), rng.choice(MEMBER_AGENTS)
            sid = secrets.token_hex(6)
            hour = rng.choice([7, 8, 12, 13, 17, 18, 19, 20, 21, 22, 23])
            if rng.random() < 0.02:
                hour = rng.choice([0, 1, 5])             # can't sleep, or an early start
            if household and rng.random() < 0.5:
                ip, hour = household
                household = None
            elif rng.random() < 0.06:
                household = (ip, hour)
            t = day.replace(hour=hour, minute=rng.randint(0, 59), second=rng.randint(0, 59))
            mistypes = 0
            if rng.random() < 0.05:                      # forgot the password, once or more
                mistypes = rng.choice([1, 1, 1, 2, 3])
            for _ in range(mistypes):
                self.query(t, "rewards", MEMBER_LOGIN_SQL, [email], 1, None, None, ip, sid, agent)
                self.add(t, "rewards", "auth.login", "failure", email, None, ip, sid, agent,
                         reason="bad_credentials")
                t += timedelta(seconds=rng.randint(10, 50))
            self.query(t, "rewards", MEMBER_LOGIN_SQL, [email], 1, None, None, ip, sid, agent)
            old, sid = sid, secrets.token_hex(6)
            self.add(t, "rewards", "auth.login", "success", email, "member", ip, sid, agent,
                     reason="ok", previous_session=old)
            t += timedelta(seconds=rng.randint(2, 20))
            self.query(t, "rewards", ACCOUNT_SQL, [member_id], 1, email, "member", ip, sid, agent)
            if rng.random() < 0.15:
                vouchers = rng.choice([1, 1, 1, 2]) if rng.random() < 0.9 else rng.choice([3, 4])
                t += timedelta(seconds=rng.randint(10, 90))
                vouchers = self.allowed_vouchers(member_id, t, vouchers)
            else:
                vouchers = 0
            if vouchers:
                points = vouchers * POINTS_PER_VOUCHER
                self.redeemed.setdefault(member_id, []).append((t, points))
                self.query(t, "rewards", REDEEM_SQL, [points, member_id, points], vouchers,
                           email, "member", ip, sid, agent)
                self.add(t, "rewards", "rewards.redeem", "success", email, "member", ip, sid,
                         agent, target=member_id, vouchers=vouchers, points=points,
                         value=vouchers * VOUCHER_VALUE)
            if rng.random() < 0.4:
                t += timedelta(minutes=rng.randint(1, 5))
                self.add(t, "rewards", "auth.logout", "success", email, "member", ip, sid, agent)

    def allowed_vouchers(self, member_id, t, wanted):
        """Vouchers the secure build would allow: never more than it accepts in one
        request, and never past the daily points cap. Normal traffic has to be
        traffic the real app would accept, or it isn't normal."""
        day_ago = t - timedelta(hours=24)
        spent = sum(p for when, p in self.redeemed.get(member_id, []) if when > day_ago)
        room = max(0, DAILY_POINTS_CAP - spent) // POINTS_PER_VOUCHER
        return min(wanted, MAX_VOUCHERS_PER_REQUEST, room)

    # ---- run ----------------------------------------------------------------
    def generate(self, end=None):
        """Build the events in memory without writing them anywhere, oldest first.
        The risk model uses this for fresh normal traffic to validate against."""
        now = end or datetime.now(TZ)
        first = (now - timedelta(days=self.days)).replace(hour=0, minute=0, second=0,
                                                         microsecond=0)
        self.events, self.redeemed = [], {}
        for d in range(self.days + 1):
            day = first + timedelta(days=d)
            self.staff_day(day)
            self.member_day(day)
        cutoff = now.astimezone(timezone.utc).isoformat(timespec="milliseconds")
        self.events = sorted((e for e in self.events if e["ts"] <= cutoff), key=lambda e: e["ts"])
        return self.events

    def run(self):
        self.generate()
        before = {a["id"] for a in self.store.alerts()}
        for e in self.events:
            self.store.log(**e)
        new_alerts = [a for a in self.store.alerts() if a["id"] not in before]
        return len(self.events), new_alerts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--days", type=int, default=7, help="days of history (default 7)")
    parser.add_argument("--seed", type=int, default=7, help="random seed, for repeatable runs")
    args = parser.parse_args(argv)
    if not 1 <= args.days <= 60:
        parser.error("--days must be between 1 and 60")

    data_dir = config.data_dir()
    shop_db = data_dir / config.SHOP_DB_NAME
    if not shop_db.exists():
        print("The lab isn't set up yet. Run:  python lab.py --reset")
        return 1
    store = SecurityStore(data_dir)
    print(f"Simulating {args.days} days of normal FreshCart activity...")
    count, alerts = Simulator(store, shop_db, args.days, args.seed).run()
    print(f"Wrote {count:,} events.")
    if alerts:
        print(f"{len(alerts)} alert(s) raised by normal activity (false positives):")
        for a in alerts:
            print(f"  {a['rule_id']}  {a['title']}  key={a['rule_key']}  hits={a['hits']}")
    else:
        print("No alerts raised: the detection rules stayed quiet on normal behaviour.")
    print("To train the behaviour risk model on this history:  python risk.py --train")
    return 0


if __name__ == "__main__":
    sys.exit(main())
