# Security checks

Every push to GitHub runs two jobs (`.github/workflows/ci.yml`):

| Job | What it does |
|---|---|
| Tests | Installs the project and runs the whole test suite: both builds, detection, the risk model, playbooks, the console, containment and the lab controller. |
| Security scans | Bandit static analysis, a check that every Bandit finding is accounted for (`tools/check_scan.py`), and pip-audit for known vulnerabilities in dependencies. |

Neither job starts FreshCart or exposes it. The tests build temporary labs and the scans
only read the code.

To run the same checks locally:

```
pip install -r requirements.txt -r requirements-dev.txt
python -m unittest discover -s tests
bandit -r loyalock freshcart soc lab.py run.py risk.py simulate.py seed.py -q
python tools/check_scan.py
pip-audit -r requirements.txt
```

## Why a "clean" Bandit scan isn't enough here

Loyalock deliberately contains vulnerable code, so a scanner that reports nothing would
mean either the planted flaws aren't there or something is hiding them. So every
finding is labelled in the code, with the reason recorded below, and
`tools/check_scan.py` runs Bandit with all suppressions ignored to prove two things on
every push:

1. **Every finding has a label**: `# nosec <ID>` plus "deliberate flaw", "reviewed" or
   "test data". An unlabelled finding fails the build.
2. **The planted flaws are still detected**, in exactly the four vulnerable-build
   functions. If a flaw is removed or a "deliberate flaw" label appears anywhere else,
   the build fails.

## Triage of every finding

Bandit 1.9.4 reports 19 findings with suppressions ignored.

### Deliberate flaws (4)

The SQL injections in the vulnerable build, which the lab exists to demonstrate.
Each has a parameterised counterpart in the secure build.

| Function | Rule | Flaw |
|---|---|---|
| `queries.staff_login_vulnerable` | B608 | Username and password pasted into the SQL text |
| `queries.member_search_vulnerable` | B608 | Search term pasted into the SQL text |
| `queries.rewards_login_vulnerable` | B608 | Email pasted into the SQL text |
| `queries.redeem_vulnerable` | B608 | Points and member ID pasted into an UPDATE |

### Reviewed false positives (12)

Bandit flags any SQL built with string formatting. In each of these, only fixed text
from the code goes into the SQL, and every value from a user goes in as a bound
parameter.

| Function | Rule | What goes into the SQL text |
|---|---|---|
| `queries.member_search_secure` | B608 | Constant column list and result limit; the term is bound |
| `queries.member_detail` | B608 | One of two constant column lists; the ID is bound |
| `detections._evaluate` | B608 | A constant WHERE clause; values are bound |
| `SecurityStore.log` | B608 | The constant list of event columns; values are bound |
| `SecurityStore.count` | B608 | WHERE clauses written as constants in `detections.py`; values are bound |
| `SecurityStore._failure_times` | B608 | `src_ip` or `actor`, chosen in code; values are bound |
| `SecurityStore.events` (2) | B608 | Clauses from `_where`, which only uses whitelisted column names; values are bound |
| `SecurityStore.iter_events` | B608 | Same as above |
| `SecurityStore.distinct` | B608 | A column name checked against the whitelist first |
| `SecurityStore.matching_block` | B608 | Repeated placeholders only |
| `SecurityStore.update_alert_details` | B608 | Constant SQL with an optional constant condition |

### Test data (3)

| Where | Rule | Why it's fine |
|---|---|---|
| `simulate.Simulator` | B311 | A seeded random generator for simulated traffic, so runs are reproducible |
| `data.seed` | B311 | A seeded generator for the fictional shop's data |
| `validate.dataset` | B311 | A seeded generator for validation incidents |

None of these produce secrets. Session IDs, CSRF tokens and the app's secret key all
come from Python's `secrets` module.

### Fixed (1)

| Where | Rule | Fix |
|---|---|---|
| `soc.create_app` | B101 | A start-up check used `assert`, which Python removes when run with `-O`. It now raises an error explicitly. |

## Dependencies

pip-audit checks `requirements.txt` against the Python Packaging Advisory Database on
every push. The latest run found no known vulnerabilities.
