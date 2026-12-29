"""The security team's own database, kept apart from FreshCart's shop data.

It holds:
  settings     the lab mode (vulnerable or secure), set only by lab.py
  events       one structured record per security-relevant action
  soc_users    analyst logins for the SOC console
  alerts       detections for analysts to triage (filled in Phase 2)

Every event is also appended to data/events.jsonl, one JSON object per line,
which is the format SIEM tools such as Splunk or Elastic ingest.

Keeping this separate means an attacker who gets into the shop database
can't quietly erase the evidence.
"""
import json
import math
import re
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from werkzeug.security import generate_password_hash

from .passwords import password_matches

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,           -- UTC, ISO 8601 with milliseconds
    request_id  TEXT,                    -- one HTTP request
    session_id  TEXT,                    -- one browser session
    app         TEXT NOT NULL,           -- freshcart | soc | lab
    portal      TEXT,                    -- staff | rewards | soc | lab
    event_type  TEXT NOT NULL,           -- e.g. auth.login, member.view, db.query
    actor       TEXT,                    -- who did it (or the username tried)
    actor_role  TEXT,
    src_ip      TEXT,
    user_agent  TEXT,
    target      TEXT,                    -- what it was done to (member id, ...)
    outcome     TEXT NOT NULL,           -- success | failure | denied | error
    mode        TEXT NOT NULL,           -- lab mode at the time
    details     TEXT                     -- JSON object with event-specific fields
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type, ts);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_auth ON events(portal, event_type, outcome, ts);

CREATE TABLE IF NOT EXISTS soc_users (
    id            INTEGER PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created    TEXT NOT NULL,
    kind       TEXT NOT NULL,            -- session | ip | staff_account | member_account | redemptions
    value      TEXT NOT NULL,
    reason     TEXT NOT NULL,
    created_by TEXT NOT NULL,
    active     INTEGER NOT NULL DEFAULT 1,
    lifted     TEXT,
    lifted_by  TEXT,
    alert_id   INTEGER                   -- the alert it was placed from, if any
);
CREATE INDEX IF NOT EXISTS idx_blocks_active ON blocks(active, kind, value);

CREATE TABLE IF NOT EXISTS ended_sessions (
    session_id TEXT PRIMARY KEY,         -- signed out, so its cookie must not work again
    ended      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sign_ins_running (
    id      INTEGER PRIMARY KEY,         -- a sign-in whose password is being checked now
    started TEXT NOT NULL,
    portal  TEXT NOT NULL,
    ip      TEXT,
    account TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created    TEXT NOT NULL,
    rule_id    TEXT NOT NULL,            -- e.g. LL-001
    title      TEXT NOT NULL,
    severity   TEXT NOT NULL,            -- low | medium | high | critical
    mitre      TEXT,                     -- ATT&CK technique, e.g. T1190
    status     TEXT NOT NULL DEFAULT 'new',  -- new | investigating | resolved | false_positive
    session_id TEXT,
    src_ip     TEXT,
    details    TEXT,
    assignee   TEXT,
    notes      TEXT,
    rule_key   TEXT,                     -- what the rule grouped on (an IP, account, member...)
    hits       INTEGER NOT NULL DEFAULT 1,
    last_seen  TEXT,
    event_id   INTEGER,                  -- the event that raised it first
    playbook   TEXT,                     -- JSON: {step_id: {"by": analyst, "at": time}}
    acknowledged TEXT,                   -- first analyst action
    contained  TEXT,                     -- first block placed from the alert
    closed     TEXT                      -- resolved or marked a false positive
);
CREATE INDEX IF NOT EXISTS idx_alerts_open ON alerts(rule_id, rule_key, status);
"""

MODES = ("vulnerable", "secure")
ALERT_STATUSES = ("new", "investigating", "resolved", "false_positive")
CLOSED_STATUSES = ("resolved", "false_positive")
NOTE_LINE = re.compile(r"^\[([^\]]+)\] ([^:]+): (.*)$")
SEVERITIES = ("low", "medium", "high", "critical")
BLOCK_KINDS = {
    "session": "Session",
    "ip": "Source IP",
    "staff_account": "Staff account",
    "member_account": "Rewards account",
    "redemptions": "All redemptions (lockdown)",
}
EVENT_COLUMNS = ("id", "ts", "request_id", "session_id", "app", "portal", "event_type",
                 "actor", "actor_role", "src_ip", "user_agent", "target", "outcome",
                 "mode", "details")
FILTERABLE = ("event_type", "portal", "outcome", "actor", "session_id", "request_id",
              "app", "src_ip", "mode")

# Demo-only analyst login for the local SOC console. Never reuse anywhere real.
DEMO_ANALYST = ("analyst", "analyst-demo-2026", "Demo Analyst")


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def minutes_between(start, end):
    """Minutes from one stored timestamp to another (never negative)."""
    a, b = datetime.fromisoformat(start), datetime.fromisoformat(end)
    return max(0.0, (b - a).total_seconds() / 60)


def _median(values):
    if not values:
        return None
    mid = len(values) // 2
    return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2


class SecurityStore:
    def __init__(self, data_dir, detect=True):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "security.db"
        self.jsonl_path = self.data_dir / "events.jsonl"
        self._file_lock = threading.Lock()
        self.detect = detect
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            self._migrate(conn)
            conn.executescript(SCHEMA)
            conn.execute("INSERT OR IGNORE INTO settings VALUES ('mode', 'secure')")
            conn.commit()

    @staticmethod
    def _migrate(conn):
        """Add columns that newer versions expect to tables made by an older one."""
        wanted = {"alerts": (("rule_key", "TEXT"), ("hits", "INTEGER NOT NULL DEFAULT 1"),
                             ("last_seen", "TEXT"), ("event_id", "INTEGER"),
                             ("playbook", "TEXT"), ("acknowledged", "TEXT"),
                             ("contained", "TEXT"), ("closed", "TEXT")),
                  "blocks": (("alert_id", "INTEGER"),)}
        for table, columns in wanted.items():
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if not cols:
                continue
            for name, kind in columns:
                if name not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _change(self):
        """For changes that depend on what is saved now. Locks before the first read, so
        changes made at the same moment take turns and none is lost. All or nothing."""
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()                       # skipped after an error, so nothing is saved

    # ---- lab mode -----------------------------------------------------------
    def get_mode(self):
        with closing(self._connect()) as conn:
            return conn.execute("SELECT value FROM settings WHERE key='mode'").fetchone()[0]

    def set_mode(self, mode):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        with closing(self._connect()) as conn:
            conn.execute("UPDATE settings SET value=? WHERE key='mode'", (mode,))
            conn.commit()

    # ---- ended sessions -----------------------------------------------------
    def end_session(self, session_id, keep_minutes):
        """Refuse this session from now on. The cookie lives in the browser, so deleting it
        there isn't enough: a copy would still work. Entries are kept until any copy of the
        cookie has expired by itself."""
        old = (datetime.now(timezone.utc) - timedelta(minutes=keep_minutes)).isoformat(
            timespec="milliseconds")
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM ended_sessions WHERE ended < ?", (old,))
            conn.execute("INSERT OR IGNORE INTO ended_sessions VALUES (?, ?)",
                         (session_id, now_utc()))
            conn.commit()

    def session_ended(self, session_id):
        with closing(self._connect()) as conn:
            return conn.execute("SELECT 1 FROM ended_sessions WHERE session_id=?",
                                (session_id,)).fetchone() is not None

    # ---- events -------------------------------------------------------------
    def log(self, *, app, event_type, outcome, mode, portal=None, request_id=None,
            session_id=None, actor=None, actor_role=None, src_ip=None, user_agent=None,
            target=None, details=None, ts=None):
        record = {
            "ts": ts or now_utc(), "request_id": request_id, "session_id": session_id,
            "app": app, "portal": portal, "event_type": event_type, "actor": actor,
            "actor_role": actor_role, "src_ip": src_ip, "user_agent": user_agent,
            "target": None if target is None else str(target), "outcome": outcome,
            "mode": mode, "details": details or {},
        }
        with closing(self._connect()) as conn:
            cur = conn.execute(
                f"INSERT INTO events ({', '.join(EVENT_COLUMNS[1:])}) "  # nosec B608  # reviewed
                f"VALUES ({', '.join('?' * (len(EVENT_COLUMNS) - 1))})",
                [json.dumps(v, default=str) if k == "details" else v
                 for k, v in record.items()])
            conn.commit()
            record["id"] = cur.lastrowid
        with self._file_lock, open(self.jsonl_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
        if self.detect:
            from .detections import evaluate      # imported here to avoid a cycle
            evaluate(self, record)
        return record["id"]

    # ---- settings stored as JSON (trap records, ...) -------------------------
    def get_json(self, key, default=None):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_json(self, key, value):
        with closing(self._connect()) as conn:
            conn.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, json.dumps(value)))
            conn.commit()

    def count(self, where, params):
        """COUNT(*) over events with a caller-written WHERE clause (used by detections)."""
        with closing(self._connect()) as conn:
            sql = f"SELECT COUNT(*) FROM events WHERE {where}"  # nosec B608  # reviewed
            return conn.execute(sql, params).fetchone()[0]

    def scalar(self, sql, params):
        with closing(self._connect()) as conn:
            row = conn.execute(sql, params).fetchone()
        return row[0] if row else None

    def recent_failures(self, portal, minutes, ip=None, username=None, any_mode=False):
        """Failed logins in the last `minutes`, by IP or by account.

        FreshCart counts only secure-mode failures, so attempts made while the
        lab was vulnerable don't lock anyone out later. The SOC console is
        always hardened, so it passes any_mode=True."""
        return len(self._failure_times(portal, minutes, ip, username, any_mode))

    def lockout_seconds(self, portal, minutes, failures, ip=None, username=None,
                        any_mode=False):
        """Seconds until a lockout lifts, or 0 if there is none.

        The lock holds while `failures` or more failed logins fall inside the
        last `minutes`, so it lifts when the oldest of the latest `failures`
        attempts ages out of that window."""
        times = self._failure_times(portal, minutes, ip, username, any_mode)
        if len(times) < failures:
            return 0
        unlock = datetime.fromisoformat(times[-failures]) + timedelta(minutes=minutes)
        left = (unlock - datetime.now(timezone.utc)).total_seconds()
        return max(1, math.ceil(left)) if left > 0 else 0

    def start_sign_in(self, portal, ip, username, minutes, failures, any_mode=False):
        """Claim a place for this sign-in. Returns its ID, or None if it must be refused.

        Sign-ins still being checked count as failures until their result is saved.
        Otherwise, many sent at the same moment would all see "no failures yet"."""
        now = datetime.now(timezone.utc)
        stale = (now - timedelta(minutes=1)).isoformat(timespec="milliseconds")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")                # one at a time from here to commit
            conn.execute("DELETE FROM sign_ins_running WHERE started < ?", (stale,))
            by_ip = conn.execute("SELECT COUNT(*) FROM sign_ins_running WHERE portal=? AND ip=?",
                                 (portal, ip)).fetchone()[0]
            by_account = conn.execute("SELECT COUNT(*) FROM sign_ins_running WHERE portal=?"
                                      " AND account=?", (portal, username)).fetchone()[0]
            by_ip += self.recent_failures(portal, minutes, ip=ip, any_mode=any_mode)
            by_account += self.recent_failures(portal, minutes, username=username, any_mode=any_mode)
            place = None
            if max(by_ip, by_account) < failures:
                place = conn.execute(
                    "INSERT INTO sign_ins_running (started, portal, ip, account) VALUES (?,?,?,?)",
                    (now.isoformat(timespec="milliseconds"), portal, ip, username)).lastrowid
            conn.commit()
        return place

    def finish_sign_in(self, place):
        """Give the place back. Call it after the result is in the event log."""
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM sign_ins_running WHERE id=?", (place,))
            conn.commit()

    def _failure_times(self, portal, minutes, ip, username, any_mode):
        """Timestamps of counted failed logins in the window, oldest first.
        Attempts refused because of a lockout don't extend it."""
        if (ip is None) == (username is None):
            raise ValueError("give exactly one of ip or username")
        column, value = ("src_ip", ip) if ip is not None else ("actor", username)
        since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(
            timespec="milliseconds")
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT ts FROM events WHERE portal=? AND {column}=?"  # nosec B608  # reviewed
                " AND event_type='auth.login' AND outcome='failure'"
                + ("" if any_mode else " AND mode='secure'") +
                " AND COALESCE(json_extract(details, '$.reason'), '') != 'locked_out'"
                " AND ts>=? ORDER BY ts",
                (portal, value, since)).fetchall()
        return [r[0] for r in rows]

    def events(self, filters=None, limit=100, offset=0, search=None):
        """Newest first. filters: exact matches on FILTERABLE columns."""
        where, params = self._where(filters, search)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ? OFFSET ?",  # nosec B608  # reviewed
                params + [limit, offset]).fetchall()
            count_sql = f"SELECT COUNT(*) FROM events {where}"  # nosec B608  # reviewed
            total = conn.execute(count_sql, params).fetchone()[0]
        return [self._row(r) for r in rows], total

    def session_timeline(self, session_id):
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM events WHERE session_id=? ORDER BY id",
                                (session_id,)).fetchall()
        return [self._row(r) for r in rows]

    def iter_events(self, filters=None, search=None):
        where, params = self._where(filters, search)
        with closing(self._connect()) as conn:
            sql = f"SELECT * FROM events {where} ORDER BY id"  # nosec B608  # reviewed
            for r in conn.execute(sql, params):
                yield self._row(r)

    def events_since(self, since, app=None):
        """Events at or after `since` (UTC ISO), oldest first."""
        sql, params = "SELECT * FROM events WHERE ts>=?", [since]
        if app:
            sql += " AND app=?"
            params.append(app)
        with closing(self._connect()) as conn:
            rows = conn.execute(sql + " ORDER BY ts, id", params).fetchall()
        return [self._row(r) for r in rows]

    def distinct(self, column):
        if column not in FILTERABLE:
            raise ValueError("unknown column")
        with closing(self._connect()) as conn:
            return [r[0] for r in conn.execute(
                f"SELECT DISTINCT {column} FROM events WHERE {column} IS NOT NULL"  # nosec B608  # reviewed
                f" ORDER BY {column}")]

    def summary(self, hours=24):
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(
            timespec="milliseconds")
        with closing(self._connect()) as conn:
            def count(sql, *p):
                return conn.execute(sql, (since, *p)).fetchone()[0]
            return {
                "events": count("SELECT COUNT(*) FROM events WHERE ts>=?"),
                "failed_logins": count("SELECT COUNT(*) FROM events WHERE ts>=?"
                                       " AND event_type='auth.login' AND outcome='failure'"),
                "logins": count("SELECT COUNT(*) FROM events WHERE ts>=?"
                                " AND event_type='auth.login' AND outcome='success'"),
                "member_views": count("SELECT COUNT(*) FROM events WHERE ts>=?"
                                      " AND event_type='member.view' AND outcome='success'"),
                "denied": count("SELECT COUNT(*) FROM events WHERE ts>=?"
                                " AND outcome='denied'"),
                "redemptions": count("SELECT COUNT(*) FROM events WHERE ts>=?"
                                     " AND event_type='rewards.redeem' AND outcome='success'"),
                "db_errors": count("SELECT COUNT(*) FROM events WHERE ts>=?"
                                   " AND event_type='db.query' AND outcome='error'"),
                "active_blocks": conn.execute(
                    "SELECT COUNT(*) FROM blocks WHERE active=1").fetchone()[0],
                "blocked_requests": count("SELECT COUNT(*) FROM events WHERE ts>=?"
                                          " AND event_type='security.blocked'"),
                "open_alerts": conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status IN ('new','investigating')"
                ).fetchone()[0],
            }

    def failed_logins_by_portal(self, hours=24):
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(
            timespec="milliseconds")
        with closing(self._connect()) as conn:
            return [dict(r) for r in conn.execute(
                "SELECT portal, src_ip, COUNT(*) AS failures, COUNT(DISTINCT actor) AS accounts,"
                " MAX(ts) AS last_seen FROM events WHERE event_type='auth.login'"
                " AND outcome='failure' AND ts>=? GROUP BY portal, src_ip"
                " ORDER BY failures DESC LIMIT 10", (since,))]

    def record_access(self, hours=24):
        """Audit trail: which staff opened which member records."""
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(
            timespec="milliseconds")
        with closing(self._connect()) as conn:
            per_staff = [dict(r) for r in conn.execute(
                "SELECT actor, actor_role, COUNT(*) AS views, COUNT(DISTINCT target) AS members,"
                " SUM(outcome='denied') AS denied, MAX(ts) AS last_seen FROM events"
                " WHERE event_type='member.view' AND ts>=? GROUP BY actor, actor_role"
                " ORDER BY views DESC", (since,))]
            recent = [self._row(r) for r in conn.execute(
                "SELECT * FROM events WHERE event_type='member.view' AND ts>=?"
                " ORDER BY id DESC LIMIT 50", (since,))]
        return per_staff, recent

    def clear_events(self):
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM alerts")
            conn.execute("DELETE FROM blocks")
            conn.commit()
        if self.jsonl_path.exists():
            self.jsonl_path.unlink()

    # ---- containment: blocks set by analysts, enforced by FreshCart ---------
    def add_block(self, kind, value, reason, created_by, alert_id=None):
        """Returns (block_id, created). An identical active block is reused.
        alert_id links the block to the alert it was placed from, which marks the
        alert contained (the first time) for response-time measurement."""
        if kind not in BLOCK_KINDS:
            raise ValueError(f"kind must be one of {tuple(BLOCK_KINDS)}")
        value = "all" if kind == "redemptions" else (value or "").strip()
        if kind == "member_account":
            value = value.lower()
        if not value:
            raise ValueError("a value is required")
        with self._change() as conn:
            row = conn.execute("SELECT id FROM blocks WHERE active=1 AND kind=? AND value=?",
                               (kind, value)).fetchone()
            if row:
                block_id, created = row["id"], False
            else:
                cur = conn.execute(
                    "INSERT INTO blocks (created, kind, value, reason, created_by, alert_id)"
                    " VALUES (?,?,?,?,?,?)",
                    (now_utc(), kind, value, reason.strip()[:300], created_by, alert_id))
                block_id, created = cur.lastrowid, True
            if alert_id:
                now = now_utc()
                conn.execute("UPDATE alerts SET contained=COALESCE(contained, ?),"
                             " acknowledged=COALESCE(acknowledged, ?) WHERE id=?",
                             (now, now, alert_id))
        return block_id, created

    def lift_block(self, block_id, lifted_by):
        with self._change() as conn:
            row = conn.execute("SELECT * FROM blocks WHERE id=? AND active=1",
                               (block_id,)).fetchone()
            if row is None:
                return None
            conn.execute("UPDATE blocks SET active=0, lifted=?, lifted_by=? WHERE id=?",
                         (now_utc(), lifted_by, block_id))
        return dict(row)

    def blocks(self, active=True, limit=100):
        with closing(self._connect()) as conn:
            if active:
                rows = conn.execute("SELECT * FROM blocks WHERE active=1 ORDER BY id DESC")
            else:
                rows = conn.execute("SELECT * FROM blocks WHERE active=0 ORDER BY id DESC"
                                    " LIMIT ?", (limit,))
            return [dict(r) for r in rows]

    def matching_block(self, session_id=None, ip=None, staff=None, member=None):
        """The first active block that applies to this request, or None."""
        pairs = [("session", session_id), ("ip", ip), ("staff_account", staff),
                 ("member_account", (member or "").lower() or None)]
        pairs = [(k, v) for k, v in pairs if v]
        if not pairs:
            return None
        clause = " OR ".join("(kind=? AND value=?)" for _ in pairs)
        params = [x for pair in pairs for x in pair]
        with closing(self._connect()) as conn:
            sql = (f"SELECT * FROM blocks WHERE active=1 AND ({clause})"  # nosec B608  # reviewed
                   " ORDER BY id LIMIT 1")
            row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None

    def redemptions_frozen(self):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM blocks WHERE active=1 AND kind='redemptions'"
                               " LIMIT 1").fetchone()
        return dict(row) if row else None

    # ---- alerts: raised by detection rules, triaged by analysts -------------
    def raise_alert(self, *, rule_id, title, severity, mitre, rule_key, event, details=None,
                    dedup_minutes=30):
        """Open an alert, or add a hit to an open one for the same rule and key.

        Repeated activity (50 failed logins in a burst) becomes one alert with a
        hit count, not 50 alerts, which keeps the analyst's queue readable."""
        ts = event["ts"]
        since = (datetime.fromisoformat(ts) - timedelta(minutes=dedup_minutes)).isoformat(
            timespec="milliseconds")
        with self._change() as conn:
            row = conn.execute(
                "SELECT id FROM alerts WHERE rule_id=? AND rule_key IS ? AND status IN"
                " ('new','investigating') AND last_seen>=? ORDER BY id DESC LIMIT 1",
                (rule_id, rule_key, since)).fetchone()
            if row:
                conn.execute("UPDATE alerts SET hits = hits + 1, last_seen=? WHERE id=?",
                             (ts, row["id"]))
                return row["id"], False
            cur = conn.execute(
                "INSERT INTO alerts (created, rule_id, title, severity, mitre, status, session_id,"
                " src_ip, details, rule_key, hits, last_seen, event_id)"
                " VALUES (?,?,?,?,?, 'new', ?,?,?,?, 1, ?, ?)",
                (ts, rule_id, title, severity, mitre, event.get("session_id"),
                 event.get("src_ip"), json.dumps(details or {}, default=str), rule_key, ts,
                 event.get("id")))
            return cur.lastrowid, True

    def alerts(self, status=None, open_only=False):
        with closing(self._connect()) as conn:
            if open_only:
                rows = conn.execute("SELECT * FROM alerts WHERE status IN ('new','investigating')"
                                    " ORDER BY id DESC").fetchall()
            elif status:
                rows = conn.execute("SELECT * FROM alerts WHERE status=? ORDER BY id DESC",
                                    (status,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
        return [self._alert(r) for r in rows]

    def alert(self, alert_id):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._alert(row) if row else None

    def _alert_in(self, conn, alert_id):
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._alert(row) if row else None

    def update_alert(self, alert_id, analyst, status=None, assign=False, note=None):
        if status is not None and status not in ALERT_STATUSES:
            raise ValueError(f"status must be one of {ALERT_STATUSES}")
        with self._change() as conn:
            alert = self._alert_in(conn, alert_id)
            if alert is None:
                return None
            notes = alert["notes"] or ""
            now = now_utc()
            if note:
                notes += f"[{now}] {analyst}: {note.strip()[:1000]}\n"
            new_status = status or alert["status"]
            acted = new_status != alert["status"] or note or assign
            closed = alert["closed"]
            if new_status in CLOSED_STATUSES:
                closed = closed or now
            else:
                closed = None                              # reopened
            conn.execute("UPDATE alerts SET status=?, assignee=?, notes=?, closed=?,"
                         " acknowledged=COALESCE(acknowledged, ?) WHERE id=?",
                         (new_status, analyst if assign else alert["assignee"],
                          notes or None, closed, now if acted else None, alert_id))
        return self.alert(alert_id)

    def set_playbook_step(self, alert_id, step_id, done, analyst):
        """Tick or untick a playbook step. Returns the updated alert."""
        with self._change() as conn:
            alert = self._alert_in(conn, alert_id)
            if alert is None:
                return None
            steps = dict(alert["playbook"])
            if done:
                steps.setdefault(step_id, {"by": analyst, "at": now_utc()})
            else:
                steps.pop(step_id, None)
            conn.execute("UPDATE alerts SET playbook=?, acknowledged=COALESCE(acknowledged, ?)"
                         " WHERE id=?", (json.dumps(steps), now_utc(), alert_id))
        return self.alert(alert_id)

    def alert_blocks(self, alert_id):
        with closing(self._connect()) as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM blocks WHERE alert_id=? ORDER BY id", (alert_id,))]

    def response_metrics(self, days=7):
        """Median minutes from alert to acknowledged, contained and closed, for alerts
        raised in the last `days`, plus how many reached each stage."""
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(
            timespec="milliseconds")
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT created, acknowledged, contained, closed FROM alerts"
                                " WHERE created>=?", (since,)).fetchall()
        out = {"days": days, "alerts": len(rows)}
        for stage in ("acknowledged", "contained", "closed"):
            mins = sorted(minutes_between(r["created"], r[stage]) for r in rows if r[stage])
            out[stage] = len(mins)
            out[f"median_{stage}"] = _median(mins)
        return out

    def update_alert_details(self, alert_id, details, last_seen, only_open=True):
        """Refresh what a batch-scored alert shows (the ML risk alert is re-scored
        as its window fills up). Resolved alerts are left as the analyst closed them."""
        with closing(self._connect()) as conn:
            conn.execute(
                "UPDATE alerts SET details=?, last_seen=MAX(last_seen, ?)"  # nosec B608  # reviewed
                " WHERE id=?"
                + (" AND status IN ('new','investigating')" if only_open else ""),
                (json.dumps(details, default=str), last_seen, alert_id))
            conn.commit()

    def alert_counts(self):
        with closing(self._connect()) as conn:
            return {r[0]: r[1] for r in conn.execute(
                "SELECT status, COUNT(*) FROM alerts GROUP BY status")}

    @staticmethod
    def _alert(row):
        d = dict(row)
        try:
            d["details"] = json.loads(d["details"]) if d.get("details") else {}
        except ValueError:
            d["details"] = {"raw": d["details"]}
        try:
            d["playbook"] = json.loads(d["playbook"]) if d.get("playbook") else {}
        except ValueError:
            d["playbook"] = {}
        d["note_lines"] = [n for n in (d.get("notes") or "").splitlines() if n]
        d["note_items"] = []
        for line in d["note_lines"]:
            m = NOTE_LINE.match(line)
            d["note_items"].append({"at": m[1], "by": m[2], "text": m[3]} if m else
                                   {"at": None, "by": None, "text": line})
        return d

    # ---- analysts -----------------------------------------------------------
    def add_analyst(self, username, password, display_name):
        with closing(self._connect()) as conn:
            conn.execute("INSERT OR REPLACE INTO soc_users (username, password_hash, display_name)"
                         " VALUES (?,?,?)", (username, generate_password_hash(password), display_name))
            conn.commit()

    def check_analyst(self, username, password):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM soc_users WHERE username=?", (username,)).fetchone()
        if password_matches(row, password):
            return dict(row)
        return None

    # ---- helpers ------------------------------------------------------------
    @staticmethod
    def _where(filters, search):
        clauses, params = [], []
        for key, value in (filters or {}).items():
            if key in FILTERABLE and value not in (None, ""):
                clauses.append(f"{key} = ?")
                params.append(value)
        if search:
            clauses.append("(details LIKE ? OR target LIKE ? OR actor LIKE ?)")
            params += [f"%{search}%"] * 3
        return ("WHERE " + " AND ".join(clauses)) if clauses else "", params

    @staticmethod
    def _row(row):
        d = dict(row)
        try:
            d["details"] = json.loads(d["details"]) if d.get("details") else {}
        except ValueError:
            d["details"] = {"raw": d["details"]}
        return d
