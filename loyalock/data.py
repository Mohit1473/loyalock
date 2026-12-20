"""FreshCart: a fictional supermarket chain and its loyalty program.

Everything here is generated. Members get example.com emails, phone numbers in
the ACMA fictional range (+61 X 5550 XXXX) and made-up card numbers. FreshCart
is not a real brand.

Tables
  stores, staff, members, products, transactions, transaction_items, redemptions
"""
import random
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from faker import Faker
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE stores (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL,
    suburb  TEXT NOT NULL,
    state   TEXT NOT NULL
);
CREATE TABLE staff (
    id             INTEGER PRIMARY KEY,
    username       TEXT UNIQUE NOT NULL,
    password_plain TEXT NOT NULL,   -- read ONLY by vulnerable mode (a flaw on purpose)
    password_hash  TEXT NOT NULL,   -- read by secure mode
    role           TEXT NOT NULL,
    store_id       INTEGER REFERENCES stores(id)
);
CREATE TABLE members (
    id             INTEGER PRIMARY KEY,
    card_number    TEXT UNIQUE NOT NULL,
    first_name     TEXT NOT NULL,
    last_name      TEXT NOT NULL,
    email          TEXT UNIQUE NOT NULL,
    phone          TEXT NOT NULL,
    suburb         TEXT NOT NULL,
    state          TEXT NOT NULL,
    date_of_birth  TEXT NOT NULL,
    joined         TEXT NOT NULL,
    points         INTEGER NOT NULL,
    has_app        INTEGER NOT NULL,   -- 1 if the member has a rewards app login
    password_plain TEXT,               -- app members only; vulnerable mode reads this
    password_hash  TEXT                -- app members only; secure mode reads this
);
CREATE TABLE products (
    id       INTEGER PRIMARY KEY,
    name     TEXT NOT NULL,
    category TEXT NOT NULL,
    price    REAL NOT NULL
);
CREATE TABLE transactions (
    id            INTEGER PRIMARY KEY,
    member_id     INTEGER NOT NULL REFERENCES members(id),
    store_id      INTEGER NOT NULL REFERENCES stores(id),
    ts            TEXT NOT NULL,
    total         REAL NOT NULL,
    points_earned INTEGER NOT NULL
);
CREATE TABLE transaction_items (
    id             INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL REFERENCES transactions(id),
    product_id     INTEGER NOT NULL REFERENCES products(id),
    qty            INTEGER NOT NULL,
    line_total     REAL NOT NULL
);
CREATE TABLE redemptions (
    id            INTEGER PRIMARY KEY,
    member_id     INTEGER NOT NULL REFERENCES members(id),
    ts            TEXT NOT NULL,
    points        INTEGER NOT NULL,
    voucher_value REAL NOT NULL,
    channel       TEXT NOT NULL,       -- 'app' or 'store'
    ip            TEXT
);
CREATE INDEX idx_members_last_name ON members(last_name);
CREATE INDEX idx_tx_member ON transactions(member_id, ts);
CREATE INDEX idx_red_member ON redemptions(member_id, ts);
"""

POINTS_PER_VOUCHER = 2000      # FreshCart rule: 2,000 points = $10 off
VOUCHER_VALUE = 10.0
APP_ACCOUNT_SHARE = 0.20       # share of members who use the rewards app

STORES = [
    ("Brunswick", "VIC"), ("Box Hill", "VIC"), ("Footscray", "VIC"), ("Frankston", "VIC"),
    ("Glen Waverley", "VIC"), ("Dandenong", "VIC"), ("Epping", "VIC"), ("Werribee", "VIC"),
    ("St Kilda", "VIC"), ("Ringwood", "VIC"), ("Geelong", "VIC"), ("Ballarat", "VIC"),
]

PRODUCTS = [
    ("Full cream milk 2L", "Dairy", 3.10), ("Greek yoghurt 1kg", "Dairy", 6.50),
    ("Tasty cheese 500g", "Dairy", 7.00), ("Butter 250g", "Dairy", 4.80),
    ("Free range eggs 12pk", "Dairy", 6.90), ("White bread 650g", "Bakery", 2.90),
    ("Sourdough loaf", "Bakery", 5.50), ("Croissants 4pk", "Bakery", 5.00),
    ("Bananas 1kg", "Fruit and veg", 3.90), ("Apples 1kg", "Fruit and veg", 4.90),
    ("Avocado", "Fruit and veg", 1.80), ("Tomatoes 1kg", "Fruit and veg", 6.90),
    ("Broccoli", "Fruit and veg", 2.50), ("Potatoes 2kg", "Fruit and veg", 4.50),
    ("Baby spinach 120g", "Fruit and veg", 3.50), ("Onions 1kg", "Fruit and veg", 3.00),
    ("Chicken breast 1kg", "Meat", 13.00), ("Beef mince 500g", "Meat", 8.00),
    ("Lamb chops 500g", "Meat", 14.50), ("Salmon fillets 250g", "Seafood", 10.50),
    ("Pasta 500g", "Pantry", 1.80), ("Basmati rice 2kg", "Pantry", 7.50),
    ("Pasta sauce 500g", "Pantry", 3.20), ("Rolled oats 750g", "Pantry", 3.40),
    ("Peanut butter 375g", "Pantry", 4.20), ("Tinned tomatoes 400g", "Pantry", 1.30),
    ("Olive oil 750ml", "Pantry", 11.00), ("Instant coffee 200g", "Drinks", 12.00),
    ("Tea bags 100pk", "Drinks", 5.00), ("Orange juice 2L", "Drinks", 5.80),
    ("Sparkling water 10pk", "Drinks", 6.50), ("Cola 1.25L", "Drinks", 3.20),
    ("Potato chips 175g", "Snacks", 4.50), ("Chocolate block 180g", "Snacks", 5.50),
    ("Muesli bars 6pk", "Snacks", 4.00), ("Frozen peas 1kg", "Frozen", 3.80),
    ("Ice cream 2L", "Frozen", 7.50), ("Frozen pizza", "Frozen", 6.00),
    ("Toilet paper 12pk", "Household", 9.50), ("Dishwashing liquid", "Household", 3.50),
    ("Laundry powder 2kg", "Household", 14.00), ("Shampoo 400ml", "Personal care", 6.00),
    ("Toothpaste 110g", "Personal care", 3.80), ("Baby wipes 80pk", "Baby", 4.20),
    ("Nappies 50pk", "Baby", 24.00), ("Dog food 3kg", "Pet", 16.00),
]

# Demo-only logins for a local app. Never reuse these anywhere real.
DEMO_STAFF = [
    ("admin", "admin-demo-2026", "admin", 1),
    ("alice", "alice-demo-2026", "store_manager", 1),
    ("bob", "bob-demo-2026", "checkout", 3),
]
# Rewards app members with known logins, each with a different points balance.
# The other members' app passwords are random and never shown.
DEMO_MEMBERS = [
    ("demo.member@example.com", "member-demo-2026", 8450),
    ("demo.saver@example.com", "saver-demo-2026", 21000),
    ("demo.weekly@example.com", "weekly-demo-2026", 4300),
    ("demo.newbie@example.com", "newbie-demo-2026", 650),
    ("demo.family@example.com", "family-demo-2026", 12750),
]
DEMO_MEMBER = DEMO_MEMBERS[0][:2]       # the main demo member

# Trap records for detection (see loyalock/detections.py). They look like ordinary
# members, so nothing in FreshCart gives them away.
# Canary members: unusual surnames no genuine staff search would type, and no app login.
CANARY_MEMBERS = [("Ines", "Quillfeather"), ("Rowan", "Vantrelle"), ("Odile", "Zarnowski")]
# Honey accounts: rewards logins that no real person uses. Any attempt is suspicious.
HONEY_ACCOUNTS = 2


def connect(path, read_only=False):
    """Open the database. read_only=True is the 'least privilege' connection."""
    if read_only:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    else:
        conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def _iso(dt):
    return dt.isoformat(timespec="seconds")


def seed(path, members=1000, seed_value=42, now=None, progress=None):
    """Create a fresh FreshCart database. Same seed_value -> same fake people."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()

    Faker.seed(seed_value)
    fake = Faker("en_AU")
    rng = random.Random(seed_value)  # nosec B311  # test data
    now = now or datetime.now(timezone.utc).replace(microsecond=0)

    stores = [(f"FreshCart {s}", s, st) for s, st in STORES]
    staff = [(u, p, generate_password_hash(p), r, sid) for u, p, r, sid in DEMO_STAFF]

    member_rows, app_members = [], 0
    for i in range(members):
        first, last = fake.first_name(), fake.last_name()
        handle = re.sub(r"[^a-z.]", "", f"{first}.{last}".lower())
        email = f"{handle}{i}@example.com"
        has_app = rng.random() < APP_ACCOUNT_SHARE
        password = None
        if i < len(DEMO_MEMBERS):                   # members with known logins
            email, password, _ = DEMO_MEMBERS[i]
            has_app = True
        elif has_app:
            password = fake.password(length=12, special_chars=False)
        if has_app:
            app_members += 1
            if progress:
                progress(app_members)
        member_rows.append([
            f"6014 {rng.randint(0, 9999):04d} {rng.randint(0, 9999):04d} {i:04d}",
            first, last, email,
            f"+61 {rng.choice('2378')} 5550 {rng.randint(0, 9999):04d}",
            fake.city(), fake.state_abbr(),
            fake.date_of_birth(minimum_age=18, maximum_age=85).isoformat(),
            _iso(now - timedelta(days=rng.randint(100, 3000))),
            0,                                       # points, filled in below
            int(has_app),
            password,
            generate_password_hash(password) if password else None,
        ])

    # Trap records replace the last few generated members.
    traps = {"canary_members": [], "honey_accounts": []}
    if members >= len(DEMO_MEMBERS) + len(CANARY_MEMBERS) + HONEY_ACCOUNTS + 5:
        for offset, (first, last) in enumerate(CANARY_MEMBERS):
            idx = members - 1 - offset
            row = member_rows[idx]
            if row[10]:
                app_members -= 1
            row[1], row[2] = first, last
            row[3] = f"{first}.{last}{idx}@example.com".lower()
            row[10], row[11], row[12] = 0, None, None
            traps["canary_members"].append(idx + 1)          # member id = position + 1
        for offset in range(HONEY_ACCOUNTS):
            idx = members - 1 - len(CANARY_MEMBERS) - offset
            row = member_rows[idx]
            if not row[10]:
                app_members += 1
            password = fake.password(length=14, special_chars=False)
            row[10], row[11], row[12] = 1, password, generate_password_hash(password)
            traps["honey_accounts"].append(row[3])

    # Shopping history: the last 90 days.
    tx_rows, item_rows, red_rows = [], [], []
    tx_id = 0
    for m_idx, row in enumerate(member_rows, start=1):
        home_store = rng.randint(1, len(stores))
        balance = rng.randint(0, 3000)               # points carried over
        for _ in range(rng.randint(0, 30)):
            tx_id += 1
            ts = now - timedelta(days=rng.uniform(0, 90))
            ts = ts.replace(hour=rng.choice([8, 9, 10, 11, 12, 13, 16, 17, 18, 19]),
                            minute=rng.randint(0, 59))
            store = home_store if rng.random() < 0.85 else rng.randint(1, len(stores))
            total = 0.0
            for pid in rng.sample(range(1, len(PRODUCTS) + 1), rng.randint(1, 12)):
                qty = rng.choice([1, 1, 1, 2, 2, 3])
                line = round(PRODUCTS[pid - 1][2] * qty, 2)
                total += line
                item_rows.append((tx_id, pid, qty, line))
            total = round(total, 2)
            earned = int(total * 10)                 # 10 points per dollar
            balance += earned
            tx_rows.append((tx_id, m_idx, store, _iso(ts), total, earned))
        while balance >= POINTS_PER_VOUCHER and rng.random() < 0.3:
            balance -= POINTS_PER_VOUCHER
            channel = "app" if row[10] and rng.random() < 0.6 else "store"
            red_rows.append((m_idx, _iso(now - timedelta(days=rng.uniform(0, 90))),
                             POINTS_PER_VOUCHER, VOUCHER_VALUE, channel, None))
        row[9] = balance
    for i, (_, _, points) in enumerate(DEMO_MEMBERS[:len(member_rows)]):
        member_rows[i][9] = points                    # known, varied balances

    with closing(connect(path)) as conn:
        conn.executescript(SCHEMA)
        conn.executemany("INSERT INTO stores (name, suburb, state) VALUES (?,?,?)", stores)
        conn.executemany("INSERT INTO staff (username, password_plain, password_hash, role,"
                         " store_id) VALUES (?,?,?,?,?)", staff)
        conn.executemany("INSERT INTO members (card_number, first_name, last_name, email,"
                         " phone, suburb, state, date_of_birth, joined, points, has_app,"
                         " password_plain, password_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         member_rows)
        conn.executemany("INSERT INTO products (name, category, price) VALUES (?,?,?)", PRODUCTS)
        conn.executemany("INSERT INTO transactions VALUES (?,?,?,?,?,?)", tx_rows)
        conn.executemany("INSERT INTO transaction_items (transaction_id, product_id, qty,"
                         " line_total) VALUES (?,?,?,?)", item_rows)
        conn.executemany("INSERT INTO redemptions (member_id, ts, points, voucher_value,"
                         " channel, ip) VALUES (?,?,?,?,?,?)", red_rows)
        conn.commit()

    return {"members": len(member_rows), "app_members": app_members,
            "transactions": len(tx_rows), "items": len(item_rows),
            "redemptions": len(red_rows), "stores": len(stores), "products": len(PRODUCTS),
            "traps": traps}
