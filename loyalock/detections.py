"""Detection rules: turn FreshCart's security events into alerts for analysts.

Every event FreshCart writes is checked against these rules as it arrives.
Each rule is mapped to a MITRE ATT&CK technique, the industry's shared
catalogue of attacker behaviour, so an analyst knows what kind of attack an
alert points to. Repeats of the same activity add hits to one open alert
instead of flooding the queue.

Thresholds are deliberately simple and are checked against a week of
simulated normal traffic (simulate.py), so the rules stay quiet on ordinary
use and fire on attacks.
"""
import re
import sys
import traceback
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    mitre: str
    mitre_name: str
    description: str

    kind: str = "rule"           # rule (checked on every event) or model (batch scored)

    @property
    def mitre_url(self):
        if not self.mitre:
            return None
        return "https://attack.mitre.org/techniques/" + self.mitre.replace(".", "/") + "/"


RULES = {r.rule_id: r for r in [
    Rule("LL-001", "Canary member record accessed", "critical", "T1213",
         "Data from Information Repositories",
         "A trap member that no genuine staff search returns was viewed or appeared in "
         "search results. This almost always means records are being dumped."),
    Rule("LL-002", "Login attempt on a honey account", "high", "T1110.004",
         "Brute Force: Credential Stuffing",
         "Someone tried to sign in to a rewards account that no real person uses. "
         "Attackers working through a leaked email list hit these."),
    Rule("LL-003", "Burst of failed logins from one source", "high", "T1110",
         "Brute Force",
         "10 or more failed logins from one address within 2 minutes."),
    Rule("LL-004", "Many accounts tried from one source", "high", "T1110.004",
         "Brute Force: Credential Stuffing",
         "Failed logins for 5 or more different accounts from one address within 10 "
         "minutes: one source cycling through many accounts."),
    Rule("LL-005", "SQL injection indicators", "high", "T1190",
         "Exploit Public-Facing Application",
         "Input shaped like SQL (a quote followed by SQL keywords or comment markers), or "
         "a database error caused by user input."),
    Rule("LL-006", "Bulk member record access", "high", "T1213",
         "Data from Information Repositories",
         "One staff account opened 15 or more different member profiles within 10 minutes."),
    Rule("LL-007", "Abnormal points redemption", "high", "T1657", "Financial Theft",
         "More than 5 vouchers in one request, or more than 10,000 points redeemed from one "
         "account within 24 hours."),
    Rule("LL-008", "Repeated access denials for a staff account", "medium", "T1078",
         "Valid Accounts",
         "A signed-in staff account was refused member profiles 3 or more times within "
         "10 minutes: probing beyond its role."),
    Rule("LL-009", "Unusual behaviour (risk model)", "medium", "",
         "Behaviour anomaly: no single technique",
         "The behaviour risk model scored an hour of activity from one source at 70 or "
         "more: far from anything in normal FreshCart traffic. Reasons are listed on "
         "the alert. Raised only by a model that passed its validation gate.", "model"),
]}

FAILED_BURST = (10, 2)          # failures, minutes
MANY_ACCOUNTS = (5, 10)         # distinct accounts, minutes
BULK_VIEWS = (15, 10)           # distinct members, minutes
DENIALS = (3, 10)               # denials, minutes
VOUCHERS_PER_REQUEST = 5
POINTS_PER_DAY = 10_000

# A quote followed somewhere by SQL syntax. A lone apostrophe (O'Brien) doesn't match.
SQLI_PATTERN = re.compile(r"'.*(--|#|/\*|;|\bor\b|\band\b|\bunion\b|\bselect\b|=)", re.I)


def _since(ts, minutes):
    return (datetime.fromisoformat(ts) - timedelta(minutes=minutes)).isoformat(
        timespec="milliseconds")


def _raise(store, rule_id, key, event, **details):
    rule = RULES[rule_id]
    return store.raise_alert(rule_id=rule_id, title=rule.title, severity=rule.severity,
                             mitre=rule.mitre, rule_key=key, event=event, details=details)


def evaluate(store, event):
    """Check one event against every rule. Never lets a rule error break FreshCart."""
    if event.get("app") != "freshcart":
        return
    try:
        _evaluate(store, event)
    except Exception:                                   # pragma: no cover - safety net
        traceback.print_exc(file=sys.stderr)


def _evaluate(store, e):
    kind, outcome, ts = e["event_type"], e["outcome"], e["ts"]
    details = e.get("details") or {}
    ip, portal, actor = e.get("src_ip"), e.get("portal"), e.get("actor")
    key_source = e.get("session_id") or ip

    # LL-001 canary members
    canaries = {str(c) for c in store.get_json("canary_members", [])}
    if canaries:
        touched = set()
        if kind == "member.view" and outcome == "success" and e.get("target") in canaries:
            touched.add(e["target"])
        if kind == "member.search":
            touched |= {str(i) for i in details.get("member_ids", [])} & canaries
        if touched:
            _raise(store, "LL-001", actor or key_source, e, canary_members=sorted(touched),
                   via=kind)

    if kind == "auth.login":
        # LL-002 honey accounts
        honey = {h.lower() for h in store.get_json("honey_accounts", [])}
        if portal == "rewards" and (actor or "").strip().lower() in honey:
            _raise(store, "LL-002", ip, e, account=actor, outcome=outcome)

        if outcome == "failure" and ip:
            window = "portal=? AND src_ip=? AND event_type='auth.login' AND outcome='failure'" \
                     " AND ts>=? AND ts<=?"
            # LL-003 burst of failures
            n, minutes = FAILED_BURST
            failures = store.count(window, (portal, ip, _since(ts, minutes), ts))
            if failures >= n:
                _raise(store, "LL-003", f"{portal}:{ip}", e, portal=portal,
                       failures_in_window=failures, window_minutes=minutes)
            # LL-004 many different accounts
            n, minutes = MANY_ACCOUNTS
            sql = f"SELECT COUNT(DISTINCT actor) FROM events WHERE {window}"  # nosec B608  # reviewed
            accounts = store.scalar(sql, (portal, ip, _since(ts, minutes), ts))
            if accounts >= n:
                _raise(store, "LL-004", f"{portal}:{ip}", e, portal=portal,
                       accounts_in_window=accounts, window_minutes=minutes)

        # LL-005 injection-shaped username or email
        if actor and SQLI_PATTERN.search(actor):
            _raise(store, "LL-005", key_source, e, field="login", input=actor[:200])

    # LL-005 injection-shaped search, or a database error from user input
    if kind == "member.search" and SQLI_PATTERN.search(details.get("term", "")):
        _raise(store, "LL-005", key_source, e, field="member search",
               input=details.get("term", "")[:200])
    if kind == "db.query" and outcome == "error" and portal in ("staff", "rewards"):
        _raise(store, "LL-005", key_source, e, field="database error",
               error=(details.get("error") or "")[:200])

    if kind == "member.view" and actor:
        # LL-006 bulk record access
        if outcome == "success":
            n, minutes = BULK_VIEWS
            members = store.scalar(
                "SELECT COUNT(DISTINCT target) FROM events WHERE event_type='member.view'"
                " AND outcome='success' AND actor=? AND ts>=? AND ts<=?",
                (actor, _since(ts, minutes), ts))
            if members >= n:
                _raise(store, "LL-006", actor, e, members_in_window=members,
                       window_minutes=minutes)
        # LL-008 repeated denials
        if outcome == "denied":
            n, minutes = DENIALS
            denied = store.count(
                "event_type='member.view' AND outcome='denied' AND actor=? AND ts>=? AND ts<=?",
                (actor, _since(ts, minutes), ts))
            if denied >= n:
                _raise(store, "LL-008", actor, e, role=e.get("actor_role"),
                       denials_in_window=denied, window_minutes=minutes)

    # LL-007 abnormal redemption
    if kind == "rewards.redeem" and outcome == "success" and e.get("target"):
        vouchers = int(details.get("vouchers") or 0)
        points = store.scalar(
            "SELECT COALESCE(SUM(json_extract(details, '$.points')), 0) FROM events"
            " WHERE event_type='rewards.redeem' AND outcome='success' AND target=?"
            " AND ts>=? AND ts<=?", (e["target"], _since(ts, 24 * 60), ts))
        if vouchers > VOUCHERS_PER_REQUEST or points > POINTS_PER_DAY:
            _raise(store, "LL-007", e["target"], e, account=actor, vouchers=vouchers,
                   points_last_24h=points)
