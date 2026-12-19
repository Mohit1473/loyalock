"""Loyalock lab controller: the tester's switchboard.

    python lab.py                      show the lab status
    python lab.py --reset              fresh FreshCart data, clear events, secure mode
    python lab.py --mode vulnerable    switch FreshCart to the deliberately insecure build
    python lab.py --mode secure        switch back to the hardened build
    python lab.py --export out.jsonl   copy all security events to a file
    python lab.py --logins             list every rewards app login (fake members)

The mode is deliberately not a button in the shop: in a real company, nobody
using the website can turn its security off.
"""
import argparse
import csv
import json
import sqlite3
import sys
from contextlib import closing

from loyalock import config, labctl
from loyalock.data import DEMO_MEMBERS, DEMO_STAFF
from loyalock.security_store import DEMO_ANALYST, MODES, SecurityStore


def status():
    data_dir = config.data_dir()
    shop = data_dir / config.SHOP_DB_NAME
    if not shop.exists():
        print("The lab isn't set up yet. Run:  python lab.py --reset")
        return 1
    store = SecurityStore(data_dir)
    s = store.summary()
    print(f"Lab mode        {store.get_mode()}")
    print(f"Data folder     {data_dir}")
    print(f"Events (24 h)   {s['events']:,}   failed logins {s['failed_logins']:,}")
    print(f"FreshCart       http://127.0.0.1:{config.FRESHCART_PORT}")
    print(f"SOC console     http://127.0.0.1:{config.SOC_PORT}")
    return 0


def logins():
    """Print every rewards app login and save them to data/member_logins.csv.

    All members are generated test data, so this is the lab's answer key.
    """
    data_dir = config.data_dir()
    shop = data_dir / config.SHOP_DB_NAME
    if not shop.exists():
        print("The lab isn't set up yet. Run:  python lab.py --reset")
        return 1
    honey = {h.lower() for h in SecurityStore(data_dir, detect=False)
             .get_json("honey_accounts", [])}
    with closing(sqlite3.connect(shop)) as conn:
        rows = [r for r in conn.execute(
            "SELECT id, first_name, last_name, email, password_plain, points FROM members"
            " WHERE has_app = 1 ORDER BY id") if r[3].lower() not in honey]
    out = data_dir / "member_logins.csv"
    with open(out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["member_id", "first_name", "last_name", "email", "password", "points"])
        writer.writerows(rows)
    width = max([len("Email")] + [len(r[3]) for r in rows]) + 2
    print(f"{'Name':<24} {'Email':<{width}} {'Password':<18} {'Points':>7}")
    for _, first, last, email, password, points in rows:
        print(f"{(first + ' ' + last)[:23]:<24} {email:<{width}} {password:<18} {points:>7,}")
    print(f"\n{len(rows)} rewards app logins. Saved to {out}")
    print("Sign in at http://127.0.0.1:%d/rewards/login" % config.FRESHCART_PORT)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--mode", choices=MODES, help="switch FreshCart's configuration")
    action.add_argument("--reset", action="store_true", help="rebuild the lab from scratch")
    action.add_argument("--export", metavar="FILE", help="write every event as JSON lines")
    action.add_argument("--logins", action="store_true",
                        help="list every rewards app login (fake members)")
    parser.add_argument("--members", type=int, default=1000, help="members to create on reset")
    parser.add_argument("--keep-events", action="store_true", help="reset data but keep events")
    args = parser.parse_args(argv)

    if args.reset:
        print(f"Building FreshCart with {args.members:,} fake members "
              "(password hashing takes a moment)...")
        counts = labctl.reset(members=args.members, keep_events=args.keep_events,
                              progress=lambda n: n % 50 == 0 and print(f"  {n} app logins hashed"))
        print()
        for name, value in counts.items():
            print(f"  {name:<13} {value:,}")
        print("\nLab mode is now: secure\n")
        print("Demo logins (local lab only)")
        print(f"  FreshCart staff    http://127.0.0.1:{config.FRESHCART_PORT}/staff/login")
        for username, password, role, _ in DEMO_STAFF:
            print(f"    {username:<8} {password:<18} {role}")
        print(f"  FreshCart rewards  http://127.0.0.1:{config.FRESHCART_PORT}/rewards/login")
        for email, password, points in DEMO_MEMBERS:
            print(f"    {email:<26} {password:<18} {points:>6,} points")
        print(f"  SOC console        http://127.0.0.1:{config.SOC_PORT}")
        print(f"    {DEMO_ANALYST[0]:<8} {DEMO_ANALYST[1]}")
        print("\nStart both apps with:  python run.py")
        return 0

    if args.mode:
        if not (config.data_dir() / config.SHOP_DB_NAME).exists():
            print("The lab isn't set up yet. Run:  python lab.py --reset")
            return 1
        previous = labctl.set_mode(args.mode)
        print(f"Lab mode: {previous} -> {args.mode}")
        if args.mode == "vulnerable":
            print("FreshCart is now deliberately insecure. Keep it on this computer only.")
        return 0

    if args.export:
        store = SecurityStore(config.data_dir())
        n = 0
        with open(args.export, "w", encoding="utf-8") as fh:
            for e in store.iter_events():
                fh.write(json.dumps(e, default=str) + "\n")
                n += 1
        print(f"Wrote {n:,} events to {args.export}")
        return 0

    if args.logins:
        return logins()

    return status()


if __name__ == "__main__":
    sys.exit(main())
