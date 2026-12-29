# Loyalock architecture

## Run it

```
py -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python lab.py --reset
python simulate.py --days 60
python risk.py --train
python run.py
```

FreshCart opens at http://127.0.0.1:5000 and the SOC console at http://127.0.0.1:5001.
`lab.py --reset` prints the demo logins. Switch builds from a second terminal with
`python lab.py --mode vulnerable` or `--mode secure`. The two middle steps are optional:
they create normal history and train the behaviour risk model. Run the tests with
`python -m unittest`.

## Vulnerable and secure builds

| Vulnerable build | Secure build |
|---|---|
| User input pasted into SQL (SQL injection) | Parameterised queries |
| Plain-text passwords | Salted password hashes |
| Unlimited login attempts | Lockout per IP and per account, with a frozen sign-in form and countdown (the server refuses attempts regardless) |
| Login says whether an email is registered | One message for every failure |
| Any staff role can open any profile | Role-based access; checkout staff can only search |
| Profiles show birth date, full card number, passwords | Data minimisation and masking |
| Redemption trusts the browser, no balance check | Server-side limits, balance check, daily cap |
| No CSRF protection, no security headers | CSRF tokens, CSP and security headers |
| Same session ID before and after login | New session ID at login and logout, and the old session is refused by the server |
| Database errors and passwords leak into messages and logs | Generic errors; only query templates are logged |


## How the parts fit

```
                   python lab.py --mode vulnerable | secure
                                    │  (sets mode, audited)
                                    ▼
 ┌──────────────────────┐   events   ┌──────────────────────┐   reads   ┌──────────────────────┐
 │ FreshCart  :5000     │ ─────────▶ │ security.db          │ ◀──────── │ SOC console  :5001   │
 │ staff portal         │            │ events.jsonl (SIEM)  │           │ analysts only        │
 │ rewards app          │ ◀───────── │ blocks, analysts,    │ ────────▶ │ overview, events,    │
 └──────────┬───────────┘  enforces  │ alerts               │  writes   │ sessions, response   │
            │ queries      blocks    └──────────────────────┘  blocks   └──────────────────────┘
            ▼
 ┌──────────────────────┐
 │ freshcart.db         │  members, staff, stores, products,
 │ (shop data)          │  transactions, redemptions
 └──────────────────────┘
```

- **FreshCart** knows nothing about the SOC. It writes security events and checks the
  blocklist on every request, the way an application ships logs and honours a WAF.
- **The SOC console** has its own analyst accounts, always runs hardened, and can't change the
  lab mode.
- **The lab mode** is set only from the command line.
- **Security data lives apart from shop data**, so an attacker who reaches the shop database
  can't quietly erase the evidence.

## SOC console pages

| Page | Used for |
|---|---|
| Overview | Last 24 hours: failed logins, denials, record views, redemptions, blocks, database errors |
| Events | Every event, filterable by type, portal, outcome, actor, source and text, with JSONL export |
| Session timeline | Everything one browser session did, in order, with one-click containment |
| Response | Lockdown switch, manual blocks, and lifting blocks when an incident is over |
| Record access | Audit trail of which staff opened which member profiles |
| Alerts | Open alerts from the detection rules and the risk model, with triage: status, owner and notes |
| Alert | One alert: its playbook checklist, containment buttons, response times, notes and an incident report download |
| Risk | Every hour of activity per source, scored by the behaviour risk model, with reasons |
| Model card | How the risk model was trained and validated, its results and its limits |

Analyst sign-ins, exports, blocks and lifts are logged too.

## Detection

Every FreshCart event is checked against these rules as it arrives
(`loyalock/detections.py`). Repeats of the same activity add hits to one open alert,
so a burst of 50 failed logins is one alert, not 50.

| Rule | Detects | Severity | MITRE ATT&CK |
|---|---|---|---|
| LL-001 | A canary member record viewed or returned by a search | critical | T1213 Data from Information Repositories |
| LL-002 | A login attempt on a honey account | high | T1110.004 Credential Stuffing |
| LL-003 | 10+ failed logins from one address in 2 minutes | high | T1110 Brute Force |
| LL-004 | Failed logins for 5+ accounts from one address in 10 minutes | high | T1110.004 Credential Stuffing |
| LL-005 | SQL-shaped input, or a database error caused by user input | high | T1190 Exploit Public-Facing Application |
| LL-006 | One staff account opening 15+ member profiles in 10 minutes | high | T1213 Data from Information Repositories |
| LL-007 | More than 5 vouchers in one request, or 10,000+ points in 24 hours | high | T1657 Financial Theft |
| LL-008 | A staff account refused member profiles 3+ times in 10 minutes | medium | T1078 Valid Accounts |

**Trap records.** `lab.py --reset` turns three members into *canaries* (unusual
surnames, no app login) and two app accounts into *honey accounts* (random passwords
nobody uses). They look like any other record; which ones they are is stored only in
the security database, and the login list hides the honey accounts.

**False-positive check.** `python simulate.py --days 60` writes two months of normal
staff and shopper behaviour from documentation-range addresses, and reports any alert
it raises. Normal is deliberately a little messy: mistyped passwords, a manager's busy
hour, early shifts, a checkout clerk following an old link to a profile, households
sharing a connection, several vouchers cashed in at once, late-night visits. Across
three 60-day runs (about 34,800 events) the rules raised none.

**Triage.** Analysts move alerts through New, Investigating, Resolved or False
positive, assign them and add notes. Every change is itself an audited event.

## Response playbooks

Every detection has a playbook (`loyalock/playbooks.py`): a checklist in four phases.

| Phase | Purpose | Example (LL-006 bulk record access) |
|---|---|---|
| Investigate | What happened, and how far did it go? | Review which profiles the account opened; ask the store manager whether there's a reason |
| Contain | Stop it | Lock the staff account; block the session |
| Recover | Undo the damage, close the gap | Assess whether it's a notifiable data breach; review the role's access |
| Close | Record the outcome | Write up what happened, what was done and what's left |

- **Actions.** Steps link to the evidence they need (the session timeline, events from
  the source, database errors, record access) or carry a containment button for the
  exact session, address or account involved. Placing a block from the alert links the
  block to it and ticks the matching step.
- **Audit.** Every step ticked or unticked is an `alert.playbook` event with who and when.
- **Closing rules.** Resolving an alert needs a closing note. If any required step is
  undone, the note records why, and the skipped steps go on the `alert.update` event. A
  false positive always needs a reason, because that's how detection improves.
- **Response times.** Each alert records when it was first acted on, first contained and
  closed. The Overview shows the 7-day medians for time to contain and time to close.
- **Incident report.** Each alert downloads as a Markdown report: summary, response
  times, the checklist with who did what, blocks placed and lifted, notes and the
  related events.

Playbooks include steps outside the lab, such as password resets and the Notifiable
Data Breaches assessment that Australian organisations must make. In a real company
those go to other teams; here the analyst records the decision.

## Behaviour risk model

Rules catch attacks that can be described in advance. The risk model
(`loyalock/risk.py`) learns what normal FreshCart activity looks like and scores how
far each hour of activity from one source strays from it, so it can flag behaviour no
rule covers, such as harvesting records slowly enough to stay under every threshold.

- **Windows.** Events are grouped by portal, source address and hour. A visit that
  crosses the hour stays in the window where it started.
- **Features.** Counts per window, log-scaled: failed sign-ins, accounts tried,
  sign-ins, searches, distinct profiles opened, permission refusals, database errors,
  redemptions, points redeemed, points cashed out in an hour with failed sign-ins,
  actions between midnight and 6 am, and the busiest minute.
- **Model.** One k-nearest-neighbour distance model per portal, trained on normal
  traffic only. A window's score is its average distance to the k most similar normal
  windows, so a big spike scores higher than a mild one. Scores map to 0–100, with the
  alert threshold at 70. Each score lists the counts furthest above normal, such as
  "12 different member profiles opened (normally up to 6)".
- **Alerts.** A window at 70 or more raises **LL-009 Unusual behaviour** (medium), one
  alert per window, for an analyst to review. It never blocks anyone automatically.
- **Storage.** `data/risk_model.json` holds the training rows, settings and the
  validation report. Loading refits the model from them, so nothing is unpickled.

**Validation gate** (`loyalock/validate.py`). Three separate data sets, so the model
is never graded on what shaped it:

| Set | Contents | Used for |
|---|---|---|
| Training | The lab's simulated normal history (60 days) | Fitting the model |
| Tuning | 14 fresh days of normal traffic and 162 labelled incidents | Choosing k |
| Test | 14 more fresh days and 162 new incidents, different random seed | The reported numbers and the gate |

Incidents come from `loyalock/scenarios.py`: nine types (credential stuffing, password
guessing, bulk record access, search scraping, role probing, injection probing, points
fraud, after-hours access, account takeover), each in an obvious form and a subtle form
that stays under the rule thresholds. They're synthetic log records built in memory,
never sent to FreshCart or written to the SOC's log. The same test events also go
through the rules, so the report compares rules, model and both together.

The gate requires recall of at least 85%, precision of at least 90% and a
false-positive rate of at most 1% on the test set, and the whole procedure must pass in
at least 4 of 5 repeats with other seeds. The SOC only raises LL-009 from a model that
passed; a failed model is kept for review.

The alert threshold (the 99.5th percentile of the training windows' own scores) is fixed
in advance, and only k is tuned.

Latest result: k = 2, recall 90.7%, precision 98.7%, false-positive rate 0.33%, 5 of 5
repeats passed. Rules alone caught 57% of test incidents. The weakest area is account
takeover (3 of 18 caught).

Getting here took three corrections:
- The first design, an Isolation Forest, failed the gate: it scored a wildly unusual
  hour about the same as a slightly rare one.
- An early 100% recall turned out to mean the simulated normal traffic was too clean to
  be a fair test, so the simulator now includes realistic edge cases.
- Tuning the alert threshold as well as k overfitted the tuning set: it passed only 3 of
  5 repeats on one lab. Fixing the threshold in advance passed 5 of 5 on both labs tried.

## Security event schema

Every event is stored in `data/security.db` and appended to `data/events.jsonl`, one JSON object
per line.

| Field | Meaning |
|---|---|
| `ts` | UTC time, ISO 8601 with milliseconds |
| `request_id` | One HTTP request (also returned as the `X-Request-ID` header) |
| `session_id` | One browser session |
| `app`, `portal` | `freshcart` (staff or rewards), `soc` or `lab` |
| `event_type` | `auth.login`, `auth.logout`, `member.search`, `member.view`, `rewards.redeem`, `db.query`, `security.csrf_rejected`, `security.blocked`, `lab.mode_change`, `response.block`, `response.lift`, `soc.export`, `alert.update`, `alert.playbook`, `alert.report` |
| `actor`, `actor_role` | Who acted, or the username that was tried |
| `src_ip`, `user_agent` | Where the request came from |
| `target` | What it acted on, such as a member ID |
| `outcome` | `success`, `failure`, `denied` or `error` |
| `mode` | The lab mode at the time |
| `details` | Event-specific fields, such as the SQL template, row count and timing for `db.query` |

## Lab commands

| Command | Does |
|---|---|
| `python lab.py` | Show the lab status |
| `python lab.py --reset` | Fresh data, clear events and blocks, secure mode, print demo logins |
| `python lab.py --mode vulnerable` / `secure` | Switch FreshCart's build |
| `python lab.py --logins` | List every rewards app login (fake members) to `data/member_logins.csv` |
| `python lab.py --export FILE` | Write every event as JSON lines |
| `python simulate.py --days 60` | Add two months of normal activity and report false positives |
| `python risk.py --train` | Train the risk model on that history, validate it and save it |
| `python risk.py` | Show the saved model's validation results and today's riskiest activity |
| `python run.py` | Start FreshCart and the SOC console |
| `docker compose up --build` | Run both in Docker, published on 127.0.0.1 only |

## Project layout

| Path | What it is |
|---|---|
| `lab.py` | Lab controller |
| `run.py` | Starts both apps |
| `freshcart/` | The target app and its pages |
| `soc/` | The SOC console and its pages |
| `loyalock/data.py` | Fake data generation |
| `loyalock/queries.py` | Vulnerable and secure queries, role rules |
| `loyalock/security_store.py` | Events, lab mode, analysts, blocks, alerts |
| `loyalock/web.py` | Local-only guard, request IDs, CSRF, headers, session cookies |
| `loyalock/detections.py` | Detection rules and their MITRE ATT&CK mapping |
| `loyalock/risk.py` | Behaviour features, the risk model, scoring and LL-009 alerts |
| `loyalock/validate.py` | Tuning, testing and the validation gate |
| `loyalock/scenarios.py` | Labelled incident scenarios for validation |
| `loyalock/playbooks.py` | Response playbooks for every detection |
| `simulate.py` | Normal-traffic simulator |
| `risk.py` | Train and inspect the risk model |
| `tools/check_scan.py` | Checks every Bandit finding is labelled and the planted flaws are still seen |
| `.github/workflows/ci.yml` | Tests and security scans on every push ([details](security-checks.md)) |
| `tests/` | 167 tests covering both builds, detection, the risk model, playbooks, the console, containment and the lab controller |
