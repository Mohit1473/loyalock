# Loyalock

Attacking, detecting and securing a supermarket loyalty program: SQL injection, account takeover and points theft.

Loyalock is a self-contained security lab built around **FreshCart**, a fictional supermarket
with 1,000 fake loyalty members. FreshCart can run as a deliberately vulnerable build or a
hardened one. A separate **SOC console** watches everything it does, so the same attack can be
run against both builds, spotted as it happens, and **stopped live**.

![SOC console session timeline with containment buttons](docs/images/soc-session.png)

## Why a supermarket loyalty program

In December 2026, an Australian supermarket disclosed that attackers had accessed a loyalty
database of around 14 million member records. Loyalty accounts are also a long-standing target
for points theft, because points work like cash but are often protected less carefully than a
bank account. Loyalock recreates three of these patterns on a safe, fake target:

| Scenario | Where | What the attacker gets |
|---|---|---|
| Bulk member data theft | Staff portal search | Names, birth dates, card numbers, passwords |
| Account takeover | Rewards app login | Access to other members' accounts |
| Points theft | Voucher redemption | Points turned into vouchers, even below zero |

## What makes it different

- **A connected story, not isolated exercises.** Stolen data leads to stolen logins, which lead to drained points, the way real incidents unfold.
- **Business-logic flaws, not just textbook bugs.** Points theft exploits a missing balance check and limit, the kind of flaw scanners don't find.
- **Live containment on the vulnerable build.** Analysts can block a session, lock an account or freeze all redemptions mid-attack, and the attacker's next click is refused.
- **Separated like a real company.** The shop, the security console and the lab controller are separate. Shop staff can't sign in to the SOC, and nobody on the website can turn security off.
- **Everything is evidence.** Every login, query, record view, block and lift is a structured event, exportable as JSON lines for SIEM tools.

## See it in action

| The attacker's next click after containment | The SOC console's overview |
|---|---|
| ![Access blocked page](docs/images/attacker-blocked.png) | ![SOC overview](docs/images/soc-overview.png) |

**Demo flow**
1. `python lab.py --mode vulnerable`, then attack FreshCart in one browser window.
2. In the SOC console, open the attacker's session timeline.
3. Click **Block session**, **Lock account** or **Freeze all redemptions**: the attacker is stopped mid-attack.
4. `python lab.py --mode secure` and repeat the attack: it fails from the first step.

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

How it fits together, the event schema and the project layout are in [docs/architecture.md](docs/architecture.md).

## Limitations

Being clear about what this lab is not:

- **Lab only.** The vulnerable build must never be hosted. Both apps refuse connections from anywhere but the local computer.
- **Synthetic data.** All members, purchases and passwords are generated. Behaviour in a real loyalty program is messier, so anything tuned here would need retuning on real traffic.
- **One source address.** Every browser in the lab connects from 127.0.0.1, so IP-based lockout and blocking are blunt here. Real attackers rotate through many addresses, which is why secure mode also locks per account.
- **Detection is still manual.** Today an analyst spots the attack in the console. Automatic detection rules and alerts are the next phase.
- **No multi-factor authentication or account recovery.** Real rewards apps need MFA and password reset flows; their absence is a gap, not a design choice.
- **Single-machine storage.** SQLite suits a lab. A production setup would use a server database and ship events to a central SIEM.
- **HTTPS assumed in production.** Secure cookies and some headers only take full effect over HTTPS, which the local lab doesn't use.
- **Docker setup not yet verified** end to end; running directly with Python is the tested path.

## Roadmap

- [x] **Phase 1:** FreshCart, SOC console, lab controller, structured events, roles, audit trail, hardening, live containment
- [ ] **Phase 2:** realistic traffic simulator, canary members, honey accounts, detection rules mapped to MITRE ATT&CK
- [ ] **Phase 3:** ML behaviour risk score with precision and recall, alert triage, automatic response playbooks
- [ ] **Phase 4:** threat model, CI security scans, incident report, demo video

## Ethics

All attacks are run only against this lab, on my own computer, with generated data. Attack
techniques were learned in PortSwigger's Web Security Academy, which provides legal practice
targets. FreshCart is not a real company. Don't point any testing tool at a system you don't own
or have written permission to test.
