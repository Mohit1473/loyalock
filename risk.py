"""Train, validate and inspect the behaviour risk model.

    python risk.py --train     train on the lab's normal history, validate, save
    python risk.py             show the saved model and today's riskiest activity

Training needs two months of normal traffic first:

    python simulate.py --days 60

The model is saved to data/risk_model.json together with its validation
report. The SOC console only raises risk alerts (LL-009) from a model that
passed the validation gate. See loyalock/risk.py and loyalock/validate.py.
"""
import argparse
import sys
import time

from loyalock import config, risk, validate
from loyalock.security_store import SecurityStore


def pct(x, digits=1):
    return f"{x * 100:.{digits}f}%"


def show_report(model):
    rep = model.report
    m, g = rep["metrics"], rep["gate"]
    crit = g["criteria"]
    print(f"\nModel: kNN distance, k = {model.k}, trained on {len(model.rows):,} windows.")
    print(f"Test set: {m['normal_windows']} normal windows and {m['incidents']} labelled incidents"
          " it never saw.\n")
    rows = [("Recall (incidents caught)", pct(m["recall"]), f">= {pct(crit['recall'], 0)}",
             g["checks"]["recall"]),
            ("Precision", pct(m["precision"]), f">= {pct(crit['precision'], 0)}",
             g["checks"]["precision"]),
            ("False-positive rate", pct(m["false_positive_rate"], 2),
             f"<= {pct(crit['false_positive_rate'], 0)}", g["checks"]["false_positive_rate"]),
            ("Repeated runs passed", f"{rep['stability']['passed']} of "
             f"{len(rep['stability']['runs'])}", f">= {rep['stability']['required']}", g["stable"])]
    print(f"  {'Measure':28} {'Result':>10} {'Gate':>8}")
    for name, value, need, ok in rows:
        print(f"  {name:28} {value:>10} {need:>8}  {'pass' if ok else 'FAIL'}")
    print(f"\nRules alone caught {pct(m['rules_recall'], 0)} of incidents; the model "
          f"{pct(m['recall'], 0)}; together {pct(m['combined_recall'], 0)}.\n")
    print(f"  {'Incident':22} {'form':8} {'tested':>6} {'rules':>6} {'model':>6} {'either':>6}")
    for t in rep["by_type"]:
        print(f"  {t['title'] if not t['subtle'] else '':22} {'subtle' if t['subtle'] else 'obvious':8}"
              f" {t['count']:>6} {t['rules']:>6} {t['model']:>6} {t['either']:>6}")
    print()
    if model.passed:
        print("PASSED the validation gate. The SOC console will use this model and raise LL-009.")
    else:
        print("FAILED the validation gate. The model is saved for review, but the SOC console"
              " won't raise alerts from it.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--train", action="store_true",
                        help="train and validate a new model from the lab's normal history")
    args = parser.parse_args(argv)

    data_dir = config.data_dir()
    shop_db = data_dir / config.SHOP_DB_NAME
    if not shop_db.exists():
        print("The lab isn't set up yet. Run:  python lab.py --reset")
        return 1
    store = SecurityStore(data_dir, detect=False)

    if args.train:
        rows = risk.training_windows(store)
        try:
            risk.RiskModel.train(rows)                  # checks there's enough history
        except ValueError as e:
            print(f"Not enough normal history to train on: {e}.")
            print("Create two months of it first:  python simulate.py --days 60")
            return 1
        print(f"Training on {len(rows):,} windows of normal activity, then validating"
              " on data the model hasn't seen...")
        started = time.monotonic()
        model = validate.train_and_validate(rows, store, shop_db, progress=print)
        path = model.save(data_dir)
        print(f"Done in {time.monotonic() - started:.0f} s. Saved {path.name}.")
        show_report(model)
        return 0 if model.passed else 2

    model = risk.load(data_dir)
    if model is None:
        print("No risk model yet. Run:  python simulate.py --days 60  then  python risk.py --train")
        return 1
    print(f"Risk model trained {model.trained_at}, "
          f"{'in use (passed its gate)' if model.passed else 'NOT in use (failed its gate)'}.")
    show_report(model)
    scored = sorted(risk.recent_windows(store, model), key=lambda r: (r["risk"], r["raw_score"]),
                    reverse=True)
    print("\nRiskiest activity in the last 24 hours:")
    for r in scored[:5]:
        why = "; ".join(x["text"] for x in r["reasons"]) or "ordinary activity"
        print(f"  risk {r['risk']:5.1f}  {r['portal']:7} {r['src_ip']:15} {why}")
    if not scored:
        print("  No FreshCart activity in the last 24 hours.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
