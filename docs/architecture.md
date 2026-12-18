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
| Unlimited login attempts | Lockout per IP and per account |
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
| Alerts | Triage queue for detection rules (Phase 2) |

Analyst sign-ins, exports, blocks and lifts are logged too.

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
| `tests/` | 70 tests covering both builds, the console, containment and the lab controller |
