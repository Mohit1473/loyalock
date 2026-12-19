"""Generate a baseline of normal FreshCart activity.

    python simulate.py              7 days of normal staff and shopper behaviour
    python simulate.py --days 14    a longer baseline

Writes ordinary security events (staff logins and member look-ups, shoppers
checking and redeeming points, the occasional mistyped password) spread over
past business hours, from realistic store and home addresses. Every event goes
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
        self.store, self.rng, self.days = store, random.Random(seed), days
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
            t = day.replace(hour=rng.randint(7, 9), minute=rng.randint(0, 59))
            if rng.random() < 0.05:                      # mistyped password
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
        for member_id, email in rng.sample(self.app_members,
                                           min(len(self.app_members), rng.randint(20, 40))):
            ip, agent = rng.choice(self.home_ips), rng.choice(MEMBER_AGENTS)
            sid = secrets.token_hex(6)
            t = day.replace(hour=rng.choice([7, 8, 12, 13, 17, 18, 19, 20, 21]),
                            minute=rng.randint(0, 59), second=rng.randint(0, 59))
            if rng.random() < 0.04:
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
                vouchers = rng.choice([1, 1, 1, 2])
                t += timedelta(seconds=rng.randint(10, 90))
                points = vouchers * POINTS_PER_VOUCHER
                self.query(t, "rewards", REDEEM_SQL, [points, member_id, points], vouchers,
                           email, "member", ip, sid, agent)
                self.add(t, "rewards", "rewards.redeem", "success", email, "member", ip, sid,
                         agent, target=member_id, vouchers=vouchers, points=points,
                         value=vouchers * VOUCHER_VALUE)
            if rng.random() < 0.4:
                t += timedelta(minutes=rng.randint(1, 5))
                self.add(t, "rewards", "auth.logout", "success", email, "member", ip, sid, agent)

    # ---- run ----------------------------------------------------------------
    def run(self):
        now = datetime.now(TZ)
        first = (now - timedelta(days=self.days)).replace(hour=0, minute=0, second=0,
                                                         microsecond=0)
        for d in range(self.days + 1):
            day = first + timedelta(days=d)
            self.staff_day(day)
            self.member_day(day)
        cutoff = now.astimezone(timezone.utc).isoformat(timespec="milliseconds")
        self.events = sorted((e for e in self.events if e["ts"] <= cutoff), key=lambda e: e["ts"])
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
