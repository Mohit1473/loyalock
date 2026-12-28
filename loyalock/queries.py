"""Every way the FreshCart app talks to its database.

VULNERABLE functions are written the insecure way on purpose, so attacks can
be demonstrated on your own machine. Each has a SECURE twin, and the comments
name the flaw and the fix. Never copy the vulnerable versions into real code.

Functions return (result, sql_text, params) so the caller can log exactly
what ran.
"""
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from werkzeug.security import check_password_hash

from .data import POINTS_PER_VOUCHER, VOUCHER_VALUE, connect

SEARCH_LIMIT = 20
MAX_SEARCH_LEN = 50
MAX_VOUCHERS_PER_REQUEST = 5
DAILY_POINTS_CAP = 10_000      # secure mode: most points one member can redeem per 24 h


class QueryError(Exception):
    """A database error that remembers the SQL that caused it, for the log."""

    def __init__(self, message, sql, params):
        super().__init__(message)
        self.sql, self.params = sql, params


class RedeemRefused(Exception):
    """Secure mode said no. The message is safe to show the member."""


def _run(db_path, sql, params=None, read_only=False, one=False):
    try:
        with closing(connect(db_path, read_only=read_only)) as conn:
            cur = conn.execute(sql, params or ())
            return cur.fetchone() if one else cur.fetchall()
    except sqlite3.Error as exc:
        raise QueryError(str(exc), sql, params) from exc


# =========================================================================
# Staff portal
# =========================================================================
def staff_login_vulnerable(db_path, username, password):
    # FLAW: input pasted into SQL text (SQL injection) + plain-text passwords.
    sql = ("SELECT id, username, role, store_id FROM staff "  # nosec B608  # deliberate flaw
           f"WHERE username = '{username}' AND password_plain = '{password}'")
    return _run(db_path, sql, one=True), sql, None


def staff_login_secure(db_path, username, password):
    # FIX: parameterised query + salted hash check.
    sql = "SELECT id, username, role, store_id, password_hash FROM staff WHERE username = ?"
    row = _run(db_path, sql, [username], read_only=True, one=True)
    if row is not None and check_password_hash(row["password_hash"], password):
        return row, sql, [username]
    return None, sql, [username]


MEMBER_LIST_COLUMNS = "id, card_number, first_name, last_name, email, suburb, state, points"
# Data minimisation in the secure build: search results show only the card's last 4 digits.
MEMBER_LIST_COLUMNS_MASKED = ("id, '•••• ' || substr(card_number, -4) AS card_number, first_name,"
                              " last_name, email, suburb, state, points")


def member_search_vulnerable(db_path, term):
    # FLAW: injection again, a full read/write connection, and full card numbers.
    sql = (f"SELECT {MEMBER_LIST_COLUMNS} FROM members "  # nosec B608  # deliberate flaw
           f"WHERE last_name LIKE '%{term}%' ORDER BY last_name LIMIT {SEARCH_LIMIT}")
    return _run(db_path, sql), sql, None


def member_search_secure(db_path, term):
    # FIX: parameterised, input capped, read-only connection (least privilege),
    #      and card numbers masked in the results (data minimisation).
    term = term[:MAX_SEARCH_LEN]
    sql = (f"SELECT {MEMBER_LIST_COLUMNS_MASKED} FROM members "  # nosec B608  # reviewed
           f"WHERE last_name LIKE ? ORDER BY last_name LIMIT {SEARCH_LIMIT}")
    params = [f"%{term}%"]
    return _run(db_path, sql, params, read_only=True), sql, params


def member_detail(db_path, member_id, secure):
    """One member's profile and last 10 shops. member_id is already an int."""
    if secure:
        # FIX: data minimisation. Staff see only what they need.
        cols = ("id, first_name, last_name, suburb, state, points, substr(joined, 1, 10) AS joined, "
                "'•••• ' || substr(card_number, -4) AS card_number")
    else:
        # FLAW: every field shown, including date of birth and full card number.
        cols = "*"
    sql = f"SELECT {cols} FROM members WHERE id = ?"  # nosec B608  # reviewed
    member = _run(db_path, sql, [member_id], read_only=secure, one=True)
    tx_sql = ("SELECT t.ts, s.name AS store, t.total, t.points_earned FROM transactions t "
              "JOIN stores s ON s.id = t.store_id WHERE t.member_id = ? "
              "ORDER BY t.ts DESC LIMIT 10")
    txs = _run(db_path, tx_sql, [member_id], read_only=True)
    return (member, txs), sql, [member_id]


# =========================================================================
# Rewards app (members)
# =========================================================================
def rewards_login_vulnerable(db_path, email, password):
    # FLAW 1: injection in the email field.
    # FLAW 2: plain-text password compare.
    # FLAW 3: different answers for "no such email" and "wrong password",
    #         which tells an attacker which emails are real members.
    sql = ("SELECT id, email, first_name, password_plain FROM members "  # nosec B608  # deliberate flaw
           f"WHERE has_app = 1 AND email = '{email}'")
    row = _run(db_path, sql, one=True)
    if row is None:
        return ("no_such_email", None), sql, None
    if row["password_plain"] != password:
        return ("wrong_password", None), sql, None
    return ("ok", row), sql, None


def rewards_login_secure(db_path, email, password):
    # FIX: parameterised, hashed, and one answer for every failure.
    sql = ("SELECT id, email, first_name, password_hash FROM members "
           "WHERE has_app = 1 AND email = ?")
    row = _run(db_path, sql, [email.strip().lower()], read_only=True, one=True)
    if row is not None and check_password_hash(row["password_hash"], password):
        return ("ok", row), sql, [email]
    return ("bad_credentials", None), sql, [email]


def rewards_account(db_path, member_id):
    sql = "SELECT id, first_name, card_number, points FROM members WHERE id = ?"
    member = _run(db_path, sql, [member_id], read_only=True, one=True)
    txs = _run(db_path,
               "SELECT t.ts, s.name AS store, t.total, t.points_earned FROM transactions t "
               "JOIN stores s ON s.id = t.store_id WHERE t.member_id = ? "
               "ORDER BY t.ts DESC LIMIT 8", [member_id], read_only=True)
    reds = _run(db_path,
                "SELECT ts, points, voucher_value, channel FROM redemptions "
                "WHERE member_id = ? ORDER BY ts DESC LIMIT 5", [member_id], read_only=True)
    return (member, txs, reds), sql, [member_id]


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def redeem_vulnerable(db_path, member_id, vouchers, ip):
    # FLAW: trusts the number sent by the browser. No balance check, no limits,
    #       so a hijacked account can be drained (or pushed below zero) at once.
    points = vouchers * POINTS_PER_VOUCHER
    sql = (f"UPDATE members SET points = points - {points} "  # nosec B608  # deliberate flaw
           f"WHERE id = {member_id}")
    try:
        with closing(connect(db_path)) as conn:
            conn.execute(sql)
            conn.execute("INSERT INTO redemptions (member_id, ts, points, voucher_value,"
                         " channel, ip) VALUES (?,?,?,?, 'app', ?)",
                         (member_id, _now().isoformat(), points, vouchers * VOUCHER_VALUE, ip))
            conn.commit()
    except sqlite3.Error as exc:
        raise QueryError(str(exc), sql, None) from exc
    return vouchers, sql, None


def redeem_secure(db_path, member_id, vouchers, ip):
    # FIX: validate on the server, cap per request and per day, and only take
    #      points the member actually has, in one transaction.
    if not 1 <= vouchers <= MAX_VOUCHERS_PER_REQUEST:
        raise RedeemRefused(f"Choose between 1 and {MAX_VOUCHERS_PER_REQUEST} vouchers.")
    points = vouchers * POINTS_PER_VOUCHER
    since = (_now() - timedelta(hours=24)).isoformat()
    sql = "UPDATE members SET points = points - ? WHERE id = ? AND points >= ?"
    params = [points, member_id, points]
    try:
        with closing(connect(db_path)) as conn:
            # Lock before reading, so requests sent at the same moment take turns.
            # Without this, each one sees the old total and they all get past the cap.
            conn.execute("BEGIN IMMEDIATE")
            used = conn.execute("SELECT COALESCE(SUM(points), 0) FROM redemptions"
                                " WHERE member_id = ? AND ts >= ?", (member_id, since)).fetchone()[0]
            if used + points > DAILY_POINTS_CAP:
                raise RedeemRefused("That's over the daily redemption limit. Try again tomorrow.")
            if conn.execute(sql, params).rowcount != 1:
                raise RedeemRefused("You don't have enough points for that.")
            conn.execute("INSERT INTO redemptions (member_id, ts, points, voucher_value,"
                         " channel, ip) VALUES (?,?,?,?, 'app', ?)",
                         (member_id, _now().isoformat(), points, vouchers * VOUCHER_VALUE, ip))
            conn.commit()
    except sqlite3.Error as exc:
        raise QueryError(str(exc), sql, params) from exc
    return vouchers, sql, params


# =========================================================================
# Access control (secure mode)
# =========================================================================
# Checkout staff only need to find a member at the till. Full profiles,
# with shopping history, are for managers and admins.
PROFILE_ROLES = frozenset({"admin", "store_manager"})


def can_view_profile(role):
    return role in PROFILE_ROLES
