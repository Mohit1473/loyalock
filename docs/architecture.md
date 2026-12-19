# Loyalock architecture

## Run it

```
py -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python lab.py --reset
python run.py
```

FreshCart opens at http://127.0.0.1:5000 and the SOC console at http://127.0.0.1:5001.
`lab.py --reset` prints the demo logins. Switch builds from a second terminal with
`python lab.py --mode vulnerable` or `--mode secure`. Run the tests with `python -m unittest`.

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
| Same session ID before and after login | New session ID at login and logout |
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
| Alerts | Open alerts from the detection rules, with triage: status, owner and notes |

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

**False-positive check.** `python simulate.py --days 30` writes a month of normal
staff and shopper behaviour (logins, look-ups, profile views, redemptions, the odd
mistyped password) from documentation-range addresses, and reports any alert it
raises. Across three 30-day runs (about 17,600 events) the rules raised none.

**Triage.** Analysts move alerts through New, Investigating, Resolved or False
positive, assign them and add notes. Every change is itself an audited event.

## Security event schema

Every event is stored in `data/security.db` and appended to `data/events.jsonl`, one JSON object
per line.

| Field | Meaning |
|---|---|
| `ts` | UTC time, ISO 8601 with milliseconds |
| `request_id` | One HTTP request (also returned as the `X-Request-ID` header) |
| `session_id` | One browser session |
| `app`, `portal` | `freshcart` (staff or rewards), `soc` or `lab` |
| `event_type` | `auth.login`, `auth.logout`, `member.search`, `member.view`, `rewards.redeem`, `db.query`, `security.csrf_rejected`, `security.blocked`, `lab.mode_change`, `response.block`, `response.lift`, `soc.export` |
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
| `python simulate.py --days 7` | Add a week of normal activity and report false positives |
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
| `simulate.py` | Normal-traffic simulator |
| `tests/` | 102 tests covering both builds, detection, the console, containment and the lab controller |
