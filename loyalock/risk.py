"""Behaviour risk scoring: a machine-learning layer on top of the detection rules.

Rules catch attacks we can describe in advance ("15 profiles in 10 minutes").
This model learns what normal FreshCart activity looks like and scores how far
an hour of activity from one source strays from it, so it can flag behaviour no
rule was written for, such as slow record harvesting that stays under every
threshold.

How it works
------------
* Activity is grouped into windows: one portal, one source address, one hour.
* Each window becomes a row of behaviour counts (failed sign-ins, profiles
  opened, points redeemed and so on). See FEATURES.
* Staff and shoppers behave differently, so each portal gets its own model,
  trained on windows of normal traffic only.
* The model is a k-nearest-neighbour distance (kNN outlier score): a window's
  score is its average distance to the k most similar normal windows, after
  log-scaling the counts and putting them on a common scale. The further a
  window sits from anything normal, the higher it scores, so a huge spike
  scores higher than a mild one.
* The alert threshold is fixed in advance from the training data alone: the
  99.5th percentile of the training windows' own scores (each scored against
  the others). Scores are mapped to a 0-100 risk with the threshold at 70.
* Every score comes with reasons: the counts that sit furthest above what
  normal windows show, in plain language.

Before the SOC uses a model it must pass a validation gate (see validate.py):
k is chosen on a tuning set, then precision, recall and false-positive rate are
measured on a separate test set of fresh normal traffic and labelled incident
scenarios that the model never saw.

The saved model is JSON (data/risk_model.json): the training rows, k, the
threshold percentile, the validation report and baselines. Loading refits the model from those rows,
which is fast and deterministic, so nothing is unpickled from disk.
"""
import json
import math
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import numpy as np
from sklearn.neighbors import NearestNeighbors

from . import config

MODEL_FILE = "risk_model.json"
MODEL_VERSION = 2
PORTALS = ("staff", "rewards")
RISK_ALERT = 70                  # risk shown at the alert threshold
THRESHOLD_PERCENTILE = 99.5      # of the training windows' own scores, fixed in advance
# Only k is tuned. Tuning the threshold as well (99.0 to 99.9) overfitted the
# tuning set: it passed 3 of 5 repeated validations on one lab, against 5 of 5
# with the threshold fixed. Kept as a tuple so the experiment is easy to rerun.
THRESHOLD_CHOICES = (THRESHOLD_PERCENTILE,)
MIN_TRAINING_WINDOWS = 2000            # about 50 days of normal history
MIN_PORTAL_WINDOWS = 300
K_CHOICES = (2, 3, 4, 5, 7, 10)
DEFAULT_K = 3
SD_FLOOR = 0.25                  # log units: a count normal traffic never shows still counts
TZ = ZoneInfo(config.DISPLAY_TZ)

# (key, how a high value reads to an analyst)
FEATURES = [
    ("failed_logins", "{v} failed sign-ins"),
    ("accounts_tried", "{v} different accounts tried at sign-in"),
    ("logins", "{v} successful sign-ins"),
    ("searches", "{v} member searches"),
    ("profiles_viewed", "{v} different member profiles opened"),
    ("denials", "{v} requests refused for lack of permission"),
    ("db_errors", "{v} database errors"),
    ("redemptions", "{v} voucher redemptions"),
    ("points_redeemed", "{v:,} points redeemed"),
    ("cashout_after_failures", "{v:,} points redeemed in the same hour as failed sign-ins"),
    ("night_actions", "{v} actions between midnight and 6 am"),
    ("peak_per_minute", "{v} actions within a single minute"),
]
FEATURE_KEYS = [k for k, _ in FEATURES]
PHRASES = dict(FEATURES)
# What each portal can do: shoppers can't search members, staff can't redeem.
PORTAL_FEATURES = {
    "staff": ["failed_logins", "accounts_tried", "logins", "searches", "profiles_viewed",
              "denials", "db_errors", "night_actions", "peak_per_minute"],
    "rewards": ["failed_logins", "accounts_tried", "logins", "redemptions", "points_redeemed",
                "cashout_after_failures", "db_errors", "night_actions", "peak_per_minute"],
}


# ---- windows and features ---------------------------------------------------
SESSION_CARRY = timedelta(minutes=60)


def _hour(ts):
    return ts.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)


def windows(events):
    """Group FreshCart events into (portal, source, hour) windows with their features.

    A visit that starts at 7:59 and redeems at 8:01 is one piece of behaviour, so
    an event stays in its session's starting hour for up to SESSION_CARRY after
    the session began. Without this, the 8 o'clock window would show a
    redemption with no sign-in, which looks odd for the wrong reason."""
    relevant = [e for e in events
                if e.get("app") == "freshcart" and e.get("portal") in PORTALS
                and not (e["event_type"] == "db.query" and e["outcome"] != "error")]
    relevant.sort(key=lambda e: e["ts"])
    starts, grouped = {}, defaultdict(list)
    for e in relevant:
        ts = datetime.fromisoformat(e["ts"])
        sid = e.get("session_id")
        if sid and sid not in starts:
            details = e.get("details") if isinstance(e.get("details"), dict) else {}
            prev = details.get("previous_session")     # secure mode renews the ID at sign-in
            starts[sid] = starts.get(prev, ts)
        hour = _hour(ts)
        began = starts.get(sid) if sid else None
        if began is not None and _hour(began) < hour and ts - began <= SESSION_CARRY:
            hour = _hour(began)
        grouped[(e.get("portal"), e.get("src_ip") or "unknown", hour.isoformat())].append(e)
    return [_window(key, evs) for key, evs in grouped.items()]


def _window(key, events):
    portal, ip, hour = key
    f = dict.fromkeys(FEATURE_KEYS, 0)
    tried, viewed, actors, signed_in, per_minute = set(), set(), set(), set(), defaultdict(int)
    for e in events:
        kind, outcome = e["event_type"], e["outcome"]
        details = e.get("details") or {}
        if not isinstance(details, dict):
            details = {}
        ts = datetime.fromisoformat(e["ts"])
        if kind == "auth.login":
            tried.add((e.get("actor") or "").lower())
            if outcome == "failure":
                f["failed_logins"] += 1
            elif outcome == "success":
                f["logins"] += 1
        elif kind == "member.search":
            f["searches"] += 1
        elif kind == "member.view":
            if outcome == "success":
                viewed.add(str(e.get("target")))
            elif outcome == "denied":
                f["denials"] += 1
        elif kind == "rewards.redeem" and outcome == "success":
            f["redemptions"] += 1
            f["points_redeemed"] += int(details.get("points") or 0)
        elif kind == "db.query":
            f["db_errors"] += 1
        if kind != "db.query":
            per_minute[ts.replace(second=0, microsecond=0)] += 1
            if ts.astimezone(TZ).hour < 6:
                f["night_actions"] += 1
        if e.get("actor"):
            actors.add(e["actor"])
            if e.get("actor_role"):          # a real, signed-in account (not a name typed at sign-in)
                signed_in.add(e["actor"])
    f["accounts_tried"] = len(tried)
    f["profiles_viewed"] = len(viewed)
    f["peak_per_minute"] = max(per_minute.values(), default=0)
    # Account takeover's usual shape: wrong passwords, then the points are cashed out.
    f["cashout_after_failures"] = f["points_redeemed"] if f["failed_logins"] else 0
    last = max(events, key=lambda e: e["ts"])
    return {"portal": portal, "src_ip": ip, "hour": hour, "features": f,
            "actors": sorted(actors)[:10], "signed_in": sorted(signed_in)[:10],
            "events": len(events), "last_event": last}


def _matrix(rows, portal):
    """Log-scaled counts for one portal's features."""
    return np.array([[math.log1p(r["features"][k]) for k in PORTAL_FEATURES[portal]]
                     for r in rows], dtype=float)


# ---- the model --------------------------------------------------------------
class _PortalModel:
    """kNN distance model for one portal."""

    def __init__(self, rows, k, percentile):
        self.k = k
        x = _matrix(rows, rows[0]["portal"]) if rows else np.zeros((0, 1))
        self.mean = x.mean(axis=0)
        self.sd = np.maximum(x.std(axis=0), SD_FLOOR)
        z = (x - self.mean) / self.sd
        self.nn = NearestNeighbors(n_neighbors=k + 1).fit(z)
        own = self.nn.kneighbors(z)[0][:, 1:].mean(axis=1)    # leave each window out
        self.median = float(np.median(own))
        self.threshold = float(np.percentile(own, percentile))

    def raw(self, x):
        return self.nn.kneighbors((x - self.mean) / self.sd, n_neighbors=self.k)[0].mean(axis=1)


class RiskModel:
    def __init__(self, rows, k=DEFAULT_K, percentile=THRESHOLD_PERCENTILE, trained_at=None,
                 report=None):
        """rows: normal training windows (portal + features)."""
        self.rows = [{"portal": r["portal"], "features": dict(r["features"])} for r in rows]
        self.k, self.percentile = k, percentile
        self.trained_at = trained_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.report = report or {}
        self.parts = {p: _PortalModel([r for r in self.rows if r["portal"] == p], k, percentile)
                      for p in PORTALS}
        self.baselines = self._baselines()

    @classmethod
    def train(cls, normal_windows, k=DEFAULT_K, percentile=THRESHOLD_PERCENTILE):
        counts = {p: sum(r["portal"] == p for r in normal_windows) for p in PORTALS}
        if len(normal_windows) < MIN_TRAINING_WINDOWS or min(counts.values()) < MIN_PORTAL_WINDOWS:
            raise ValueError(f"need at least {MIN_TRAINING_WINDOWS} windows of normal activity"
                             f" ({MIN_PORTAL_WINDOWS} per portal), got {len(normal_windows)}"
                             f" ({counts['staff']} staff, {counts['rewards']} rewards)")
        return cls(normal_windows, k, percentile)

    def _raw(self, rows):
        out = np.zeros(len(rows))
        for portal, part in self.parts.items():
            idx = [i for i, r in enumerate(rows) if r["portal"] == portal]
            if idx:
                out[idx] = part.raw(_matrix([rows[i] for i in idx], portal))
        return out

    def _baselines(self):
        """Per portal: the 99th percentile of each count in normal windows."""
        out = {}
        for portal in PORTALS:
            rows = [r["features"] for r in self.rows if r["portal"] == portal]
            out[portal] = {k: float(np.percentile([r[k] for r in rows], 99)) for k in FEATURE_KEYS}
        return out

    # 0-100: 0 at the median normal window, RISK_ALERT at the threshold.
    def risk(self, raw, portal):
        part = self.parts[portal]
        span = max(part.threshold - part.median, 1e-9)
        z = max(0.0, (raw - part.median) / span)
        k = -math.log(1 - RISK_ALERT / 100)
        return round(100 * (1 - math.exp(-k * z)), 1)

    def score(self, rows):
        """Adds risk, flagged and reasons to each window (in place) and returns them."""
        if not rows:
            return rows
        for row, raw in zip(rows, self._raw(rows)):
            part = self.parts[row["portal"]]
            row["raw_score"] = float(raw)
            row["risk"] = self.risk(raw, row["portal"])
            row["flagged"] = bool(raw >= part.threshold)
            row["reasons"] = self.reasons(row)
        return rows

    def reasons(self, row, limit=3):
        base = self.baselines.get(row["portal"], {})
        found = []
        for key in PORTAL_FEATURES[row["portal"]]:
            value, usual = row["features"][key], base.get(key, 0.0)
            if value > usual and value > 0:
                found.append(((value - usual) / (usual + 1), key, value, usual))
        found.sort(reverse=True)
        out = [{"feature": k, "value": v, "usual": round(u, 1),
                "text": PHRASES[k].format(v=v), "normal": _normal_text(u)}
               for _, k, v, u in found[:limit]]
        if not out and row.get("flagged"):
            out.append({"feature": None, "value": None, "usual": None,
                        "text": "an unusual combination of otherwise ordinary activity",
                        "normal": ""})
        return out

    # ---- saving -------------------------------------------------------------
    def to_dict(self):
        return {"version": MODEL_VERSION, "algorithm": "kNN distance", "k": self.k,
                "features": PORTAL_FEATURES, "trained_at": self.trained_at,
                "training_windows": len(self.rows),
                "threshold_percentile": self.percentile, "risk_alert": RISK_ALERT,
                "baselines": self.baselines, "report": self.report, "rows": self.rows}

    def save(self, data_dir):
        path = Path(data_dir) / MODEL_FILE
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=1), encoding="utf-8")
        tmp.replace(path)
        return path

    @property
    def passed(self):
        return bool(self.report.get("gate", {}).get("passed"))


def _normal_text(usual):
    if usual < 1:
        return "normally none"
    return f"normally up to {usual:,.0f}"


_cache = {}


def load(data_dir):
    """The saved model, or None. Cached per file version."""
    path = Path(data_dir) / MODEL_FILE
    try:
        stamp = path.stat().st_mtime_ns
    except FileNotFoundError:
        return None
    hit = _cache.get(str(path))
    if hit and hit[0] == stamp:
        return hit[1]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("version") != MODEL_VERSION or data.get("features") != PORTAL_FEATURES:
            return None
        model = RiskModel(data["rows"], int(data["k"]), float(data["threshold_percentile"]),
                          data.get("trained_at"), data.get("report"))
    except (ValueError, KeyError, TypeError):
        return None
    _cache[str(path)] = (stamp, model)
    return model


# ---- training data from the lab's own history -------------------------------
def training_windows(store):
    """Windows of the simulated normal history in the security store."""
    events = [e for e in store.iter_events()
              if isinstance(e.get("details"), dict) and e["details"].get("simulated")]
    return windows(events)


# ---- live scoring for the SOC -----------------------------------------------
_last_refresh = {}
REFRESH_SECONDS = 15


def recent_windows(store, model, hours=24):
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).replace(
        minute=0, second=0, microsecond=0).isoformat(timespec="milliseconds")
    events = store.events_since(since, app="freshcart")
    return model.score(windows(events))


def refresh(store, data_dir, force=False):
    """Score the last 24 hours and raise LL-009 for flagged windows.

    Only a model that passed its validation gate raises alerts. Runs at most
    every REFRESH_SECONDS unless forced. Returns (model, scored windows)."""
    model = load(data_dir)
    if model is None:
        return None, []
    key = str(data_dir)
    now = time.monotonic()
    rows = recent_windows(store, model)
    if model.passed and (force or now - _last_refresh.get(key, 0) >= REFRESH_SECONDS):
        _last_refresh[key] = now
        for row in rows:
            if row["flagged"]:
                _alert(store, row)
    rows.sort(key=lambda r: (r["risk"], r["raw_score"]), reverse=True)
    return model, rows


def _alert(store, row):
    from .detections import RULES                     # avoid an import cycle
    rule = RULES["LL-009"]
    rule_key = f"{row['portal']}:{row['src_ip']}:{row['hour']}"
    details = {"risk": row["risk"], "portal": row["portal"], "window_start": row["hour"],
               "accounts": row["actors"], "signed_in": row["signed_in"],
               "reasons": [r["text"] + (f" ({r['normal']})" if r["normal"] else "")
                           for r in row["reasons"]]}
    existing = store.scalar("SELECT id FROM alerts WHERE rule_id='LL-009' AND rule_key=?",
                            (rule_key,))
    if existing:
        store.update_alert_details(existing, details, row["last_event"]["ts"],
                                   only_open=True)
        return existing
    alert_id, _ = store.raise_alert(rule_id=rule.rule_id, title=rule.title,
                                    severity=rule.severity, mitre=rule.mitre,
                                    rule_key=rule_key, event=row["last_event"], details=details)
    return alert_id
