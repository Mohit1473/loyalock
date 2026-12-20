"""Validation gate for the behaviour risk model.

Three separate sets of data, so the model is never graded on what shaped it:

* training: the lab's simulated normal history (normal behaviour only),
* tuning: fresh simulated traffic plus labelled incidents, used only to choose
  k (how many neighbours the model compares against),
* test: more fresh traffic with a different random seed plus new labelled
  incidents. The reported numbers and the gate decision come from this set.

Incidents are the scenarios in scenarios.py, in obvious and subtle forms.

It reports, at the model's alert threshold:

* recall: the share of incidents with at least one flagged window,
* false-positive rate: the share of normal windows flagged,
* precision: flagged incidents / (flagged incidents + flagged normal windows).
  Precision depends on how common incidents are, so it is reported for this
  test mix (about one incident per four normal windows) and should not be
  read as a production figure.

The same events also go through the detection rules (in a throwaway store), so
the report shows what the rules catch, what the model catches, and what they
catch together.

The whole procedure is then repeated with other seeds (REPEATS). The gate
requires the main run to pass and the method to pass in most repeats, so one
lucky split can't promote a model.

The SOC only uses a model that passes the gate.
"""
import random
import shutil
import tempfile
from datetime import datetime

from . import risk, scenarios
from .security_store import SecurityStore

GATE = {"recall": 0.85, "precision": 0.90, "false_positive_rate": 0.01}
REPEATS = ((21, 11), (22, 12), (23, 13), (24, 14), (25, 15))   # (tuning seed, test seed)
MIN_REPEATS_PASSED = 4
PER_TYPE = 18                 # incidents of each type; one in three is subtle
HOLDOUT_DAYS = 14


def dataset(store, shop_db, seed, holdout_days=HOLDOUT_DAYS, per_type=PER_TYPE):
    """Fresh normal traffic and labelled incidents, built in memory."""
    import simulate                                    # top-level script; imported lazily
    rng = random.Random(seed)  # nosec B311  # test data
    sim = simulate.Simulator(store, shop_db, holdout_days, seed=seed + 1000)
    # Whole days ending at midnight, so the test set doesn't depend on the time of day.
    midnight = datetime.now(risk.TZ).replace(hour=0, minute=0, second=0, microsecond=0)
    normal_events = sim.generate(end=midnight)
    days = sorted({e["ts"][:10] for e in normal_events})
    builder = scenarios.ScenarioBuilder(sim, rng)
    incidents = []
    for kind in scenarios.TYPES:
        for i in range(per_type):
            subtle = i % 3 == 2
            day = datetime.fromisoformat(rng.choice(days[1:-1] or days) + "T00:00:00+00:00")
            start = day.astimezone(risk.TZ).replace(hour=rng.randint(9, 19),
                                                    minute=rng.randint(0, 8),
                                                    second=rng.randint(0, 59))
            events = builder.build(kind, start, subtle)
            incidents.append({"kind": kind, "subtle": subtle, "events": events,
                              "windows": risk.windows(events),
                              "ips": {e["src_ip"] for e in events}})
    return {"seed": seed, "days": holdout_days, "normal_events": normal_events,
            "normal_windows": risk.windows(normal_events), "incidents": incidents}


def _model_hits(model, data):
    """(incidents caught, normal windows flagged, max risk per incident)."""
    false_pos = sum(r["flagged"] for r in model.score(data["normal_windows"]))
    caught, risks = [], []
    for inc in data["incidents"]:
        rows = model.score(inc["windows"])
        caught.append(any(r["flagged"] for r in rows))
        risks.append(max((r["risk"] for r in rows), default=0.0))
    return caught, false_pos, risks


FPR_TARGET = 0.0075           # tuning aims below the gate's limit, leaving a margin


def choose_settings(train_rows, tuning):
    """Pick k on the tuning set: the highest recall with a false-positive rate
    under FPR_TARGET. Nothing from the test set is used. (The loop also covers
    risk.THRESHOLD_CHOICES, which holds only the fixed threshold.)"""
    results = []
    n_norm = len(tuning["normal_windows"])
    for k in risk.K_CHOICES:
        for pct in risk.THRESHOLD_CHOICES:
            caught, fp, _ = _model_hits(risk.RiskModel(train_rows, k, pct), tuning)
            results.append({"k": k, "percentile": pct,
                            "recall": _ratio(sum(caught), len(caught)),
                            "false_positive_rate": _ratio(fp, n_norm), "false_positives": fp})
    allowed = [r for r in results if r["false_positive_rate"] <= FPR_TARGET]
    if allowed:
        best = max(allowed, key=lambda r: (r["recall"], -r["false_positive_rate"], r["k"]))
    else:
        best = min(results, key=lambda r: (r["false_positive_rate"], -r["recall"]))
    return best, results


def train_and_validate(train_rows, store, shop_db, repeats=REPEATS, progress=None,
                       holdout_days=HOLDOUT_DAYS, per_type=PER_TYPE):
    """Choose k, fit the model, attach its test-set report and the gate decision.
    The first (tuning, test) pair is the main run; the rest check stability."""
    say = progress or (lambda msg: None)
    runs, model = [], None
    for n, (tune_seed, test_seed) in enumerate(repeats):
        say(f"Validation run {n + 1} of {len(repeats)}...")
        best, tuning_results = choose_settings(
            train_rows, dataset(store, shop_db, tune_seed, holdout_days, per_type))
        k, pct = best["k"], best["percentile"]
        candidate = risk.RiskModel.train(train_rows, k, pct)
        test = dataset(store, shop_db, test_seed, holdout_days, per_type)
        if n == 0:
            model = candidate
            report = evaluate(model, test)
            report["tuning"] = {"seed": tune_seed, "chosen_k": k, "chosen_percentile": pct,
                                "fpr_target": FPR_TARGET, "results": tuning_results}
            checks = report["gate"]["checks"]
        else:
            caught, fp, _ = _model_hits(candidate, test)
            m = {"recall": _ratio(sum(caught), len(caught)),
                 "false_positive_rate": _ratio(fp, len(test["normal_windows"])),
                 "precision": _ratio(sum(caught), sum(caught) + fp)}
            checks = _checks(m)
        runs.append({"tuning_seed": tune_seed, "test_seed": test_seed, "k": k,
                     "percentile": pct,
                     "passed": all(checks.values()),
                     **({key: report["metrics"][key] for key in GATE} if n == 0 else m)})
    passed_runs = sum(r["passed"] for r in runs)
    main_ok = runs[0]["passed"]
    stable = passed_runs >= min(MIN_REPEATS_PASSED, len(runs))
    report["stability"] = {"runs": runs, "passed": passed_runs,
                           "required": min(MIN_REPEATS_PASSED, len(runs))}
    report["gate"].update(passed=main_ok and stable, main_run_passed=main_ok, stable=stable)
    model.report = report
    return model


def _checks(m):
    return {"recall": m["recall"] >= GATE["recall"],
            "precision": m["precision"] >= GATE["precision"],
            "false_positive_rate": m["false_positive_rate"] <= GATE["false_positive_rate"]}


def evaluate(model, data):
    """Score the model and the rules on one data set (normally the test set)."""
    incidents = data["incidents"]
    caught_list, false_pos, risks = _model_hits(model, data)
    for inc, caught, top in zip(incidents, caught_list, risks):
        inc["model"], inc["risk"] = caught, top

    rule_hits, rule_false_pos = _rules(data["normal_events"], incidents)
    for inc in incidents:
        inc["rules"] = bool(inc["ips"] & rule_hits)

    caught = sum(i["model"] for i in incidents)
    n_inc, n_norm = len(incidents), len(data["normal_windows"])
    metrics = {
        "incidents": n_inc, "normal_windows": n_norm,
        "recall": _ratio(caught, n_inc),
        "false_positive_rate": _ratio(false_pos, n_norm),
        "precision": _ratio(caught, caught + false_pos),
        "false_positives": false_pos,
        "rules_recall": _ratio(sum(i["rules"] for i in incidents), n_inc),
        "rules_false_positives": rule_false_pos,
        "combined_recall": _ratio(sum(i["model"] or i["rules"] for i in incidents), n_inc),
    }
    by_type = []
    for kind, (title, about) in scenarios.TYPES.items():
        for subtle in (False, True):
            group = [i for i in incidents if i["kind"] == kind and i["subtle"] == subtle]
            by_type.append({
                "kind": kind, "title": title, "about": about, "subtle": subtle,
                "count": len(group),
                "model": sum(i["model"] for i in group),
                "rules": sum(i["rules"] for i in group),
                "either": sum(i["model"] or i["rules"] for i in group),
                "median_risk": sorted(i["risk"] for i in group)[len(group) // 2] if group else 0,
            })
    checks = _checks(metrics)
    return {"evaluated_at": datetime.now(risk.TZ).isoformat(timespec="seconds"),
            "test_seed": data["seed"], "holdout_days": data["days"], "metrics": metrics,
            "by_type": by_type,
            "gate": {"criteria": GATE, "min_repeats_passed": MIN_REPEATS_PASSED,
                     "checks": checks, "passed": all(checks.values())}}


def _ratio(a, b):
    return round(a / b, 4) if b else 0.0


def _rules(normal_events, incidents):
    """Run every event through the detection rules in a throwaway store.
    Returns (incident source addresses that raised an alert, false-positive alerts)."""
    tmp = tempfile.mkdtemp(prefix="loyalock-validate-")
    try:
        temp = SecurityStore(tmp)
        events = list(normal_events) + [e for i in incidents for e in i["events"]]
        for e in sorted(events, key=lambda e: e["ts"]):
            temp.log(**e)
        incident_ips = {ip for i in incidents for ip in i["ips"]}
        hit_ips, false_pos = set(), 0
        for a in temp.alerts():
            if a["src_ip"] in incident_ips:
                hit_ips.add(a["src_ip"])
            else:
                false_pos += 1
        return hit_ips, false_pos
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
