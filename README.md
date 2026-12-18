# Loyalock

Attacking, detecting and securing a supermarket loyalty program: SQL injection, account takeover and points theft.

Loyalock is a self-contained security lab. **FreshCart**, a fictional supermarket chain
with 1,000 fake loyalty members, is the target. A separate **SOC console** is the
defenders' tool. A **lab controller** switches FreshCart between a deliberately
vulnerable build and a hardened one, so the same attack can be run against both and
the difference shown side by side.

> Everything runs on your own computer with generated data. Both apps refuse
> connections from anywhere but this computer, and the vulnerable build must never be
> put online. FreshCart is not a real company.

## Why a supermarket loyalty program

In December 2026, an Australian supermarket disclosed that attackers had accessed a
loyalty database of around 14 million member records: names, dates of birth,
addresses, emails, phone numbers and card numbers. Loyalty accounts have also long been
targeted with reused passwords to steal points. Loyalock recreates three of those
patterns on a safe, fake target:

| Scenario | Target | Real-world pattern |
|---|---|---|
| 1. Bulk member data theft | Staff portal member search | Mass export of loyalty member records |
| 2. Account takeover | Rewards app login | Credential stuffing with passwords leaked elsewhere |
| 3. Points theft | Rewards redemption | Draining a hijacked account's points |

## Architecture

```
                   python lab.py --mode vulnerable | secure
                                    │  (sets mode, audited)
                                    ▼
 ┌──────────────────────┐   events   ┌──────────────────────┐   reads   ┌──────────────────────┐
 │ FreshCart  :5000     │ ─────────▶ │ security.db          │ ◀──────── │ SOC console  :5001   │
 │ staff portal         │            │ events.jsonl (SIEM)  │           │ analysts only        │
 │ rewards app          │            │ soc_users, alerts    │           │ overview, events,    │
 └──────────┬───────────┘            └──────────────────────┘           │ sessions, audit      │
            │ queries                                                    └──────────────────────┘
            ▼
 ┌──────────────────────┐
 │ freshcart.db         │  members, staff, stores, products,
 │ (shop data)          │  transactions, redemptions
 └──────────────────────┘
```

The roles are kept apart the way a real company would keep them:

- **FreshCart** knows nothing about the SOC. It only writes security events, the way an
  application ships its logs to a security team.
- **The SOC console** has its own analyst accounts. Shop staff can't sign in to it, and
  it can't change the lab mode.
- **The lab mode** is set only from the command line. Nobody using the website can turn
  its security off.
- **Security data lives apart from shop data**, so an attacker who reaches the shop
  database can't quietly erase the evidence.

## Roadmap

- [x] **Phase 1:** FreshCart target, separate SOC console, lab controller, structured security events, role-based access, record-access audit trail, secure-mode hardening, live containment, Docker, 65 tests
- [ ] **Phase 2:** normal staff and shopper traffic simulator, canary members, honey accounts, detection rules mapped to MITRE ATT&CK
- [ ] **Phase 3:** ML behaviour risk score with precision/recall and a validation gate, alert triage workflow, response playbooks
- [ ] **Phase 4:** threat model, OWASP and ATT&CK mapping docs, CI security scans, breach report, demo video

## Vulnerable and secure builds

| # | Vulnerable build | Secure build |
|---|---|---|
| 1 | Input pasted into SQL text (SQL injection) in staff login, member search and rewards login | Parameterised queries (`?` placeholders) |
| 2 | Plain-text password columns | Salted password hashes |
| 3 | Unlimited login attempts | Lockout after 5 failures in 5 minutes, per IP **and** per account |
| 4 | Rewards login says whether an email is registered | One message for every failure |
| 5 | Any staff role can open any member profile | Role-based access: checkout staff can search but not open profiles |
| 6 | Profiles show every field, including date of birth, full card number and password columns | Data minimisation: masked card, no date of birth or credentials |
| 7 | Search uses a full read/write connection | Read-only connection (least privilege), input capped at 50 characters |
| 8 | Redemption trusts the number sent by the browser, with no balance check or limit | Server-side checks: 1–5 vouchers, enough points, 10,000-point daily cap, one transaction |
| 9 | No CSRF protection on forms | CSRF token required on every form |
| 10 | No security headers | CSP, frame denial, no MIME sniffing, no referrer, permissions policy |
| 11 | Session cookie readable by scripts, no SameSite; same session ID before and after login and logout | HttpOnly, SameSite=Lax, 30-minute expiry; new session ID at login and at logout |
| 12 | Database errors shown to the user | Generic message, details only in the security log |
| 13 | Built query, password included, written to the log | Only the query template and parameters are logged |

Each pair sits side by side in `loyalock/queries.py` and `freshcart/__init__.py`, with
comments naming the flaw and the fix.

## Run it (Windows)

```
py -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python lab.py --reset
python run.py
```

`lab.py --reset` prints the demo logins. Then open:

- **FreshCart:** http://127.0.0.1:5000
- **SOC console:** http://127.0.0.1:5001

To switch builds, open a second terminal (activate `.venv` there too):

```
python lab.py --mode vulnerable
python lab.py --mode secure
python lab.py                   (show status)
python lab.py --export events.jsonl
python lab.py --logins          (every rewards app login, saved to data/member_logins.csv)
```

Run the tests (about 6 seconds):

```
python -m unittest
```

### With Docker

```
docker compose up --build
docker compose exec lab python lab.py --mode vulnerable
```

The container runs as an unprivileged user on a read-only filesystem, and its ports are
published on `127.0.0.1` only.

## The SOC console

| Page | What an analyst uses it for |
|---|---|
| **Overview** | Last 24 hours at a glance: failed logins, denied actions, record views, redemptions, database errors, and failed logins grouped by source |
| **Events** | Every security event, filterable by type, portal, outcome, actor, source and free text, with JSONL export |
| **Session timeline** | Everything one browser session did, in order, linked to the session it came from before signing in |
| **Response** | Live containment: block a session or source IP, lock a staff or rewards account, or freeze all redemptions (lockdown), each with a reason; lift blocks when the incident is over |
| **Record access** | The audit trail: which staff opened which member profiles, and which attempts were denied |
| **Alerts** | Triage queue for detection rules (Phase 2) |

Analyst sign-ins, exports, blocks and lifts are themselves logged, as they would be in a real SOC.

## Prevent, detect, respond

Loyalock shows all three layers of defence:

| Layer | In Loyalock | When it acts |
|---|---|---|
| **Prevent** | The secure build fixes the flaws | Before an attack |
| **Detect** | Security events and the SOC console (detection rules in Phase 2) | During an attack |
| **Respond** | Containment from the SOC console, enforced by FreshCart on every request | During an attack, **even on the vulnerable build** |

### Demo flow

1. `python lab.py --mode vulnerable`, then attack FreshCart in one browser window.
2. In the SOC console, open the attacker's session timeline: every step is there.
3. Click **Block session**, **Block IP**, **Lock account** or **Freeze all redemptions**.
   The attacker's very next request gets *Access blocked*.
4. `python lab.py --mode secure` and run the same attack again: it fails from the first step.

That is the full incident cycle: attack, spot it, stop it live, then fix it for good.

## Security event schema

Every event is stored in `data/security.db` and appended to `data/events.jsonl`, one JSON
object per line, ready for SIEM tools such as Splunk or Elastic.

| Field | Meaning |
|---|---|
| `ts` | UTC time, ISO 8601 with milliseconds |
| `request_id` | One HTTP request (also sent back as the `X-Request-ID` header) |
| `session_id` | One browser session |
| `app`, `portal` | `freshcart` (staff or rewards), `soc` or `lab` |
| `event_type` | `auth.login`, `auth.logout`, `member.search`, `member.view`, `rewards.redeem`, `db.query`, `security.csrf_rejected`, `security.blocked`, `lab.mode_change`, `response.block`, `response.lift`, `soc.export` |
| `actor`, `actor_role` | Who acted, or the username that was tried |
| `src_ip`, `user_agent` | Where the request came from |
| `target` | What it acted on, such as a member ID |
| `outcome` | `success`, `failure`, `denied` or `error` |
| `mode` | The lab mode at the time |
| `details` | Event-specific fields, such as the SQL template, row count and timing for `db.query` |

## Project layout

| Path | What it is |
|---|---|
| `lab.py` | Lab controller: reset, mode, status, export |
| `run.py` | Starts FreshCart and the SOC console together |
| `freshcart/` | The target app and its templates |
| `soc/` | The SOC console and its templates |
| `loyalock/data.py` | Fake data (Faker, `example.com` emails, fictional phone range, made-up card numbers) |
| `loyalock/queries.py` | Vulnerable and secure database queries, role rules |
| `loyalock/security_store.py` | Security events, lab mode, analysts, containment blocks, alerts |
| `loyalock/web.py` | Local-only guard, request IDs, CSRF, headers, session cookies |
| `tests/` | 65 tests covering both builds, the console, containment and the lab controller |

## Ethics

All attacks in this project are run only against this lab, on my own computer, with
generated data. Attack techniques were learned in PortSwigger's Web Security Academy,
which provides legal practice targets. Don't point any testing tool at a system you
don't own or have written permission to test.
