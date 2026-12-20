# Loyalock

[![CI](https://github.com/Mohit1473/loyalock/actions/workflows/ci.yml/badge.svg)](https://github.com/Mohit1473/loyalock/actions/workflows/ci.yml)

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
- **Detection that's tested both ways.** Eight rules, each mapped to MITRE ATT&CK and backed by canary records and honey accounts, fire on attacks and stayed silent across six months of simulated normal traffic.
- **Machine learning that has to earn its place.** A behaviour risk model flags activity no rule was written for, with plain-language reasons. It's only switched on after passing a validation gate on held-out data: on the latest run it caught 91% of labelled test incidents with 0.33% false positives, against 57% for the rules, and passed all five repeated runs. Its weak spots are published on its model card.
- **Live containment on the vulnerable build.** Analysts can block a session, lock an account or freeze all redemptions mid-attack, and the attacker's next click is refused.
- **A playbook for every alert.** Each detection comes with investigate, contain, recover and close steps, one-click containment from the checklist, time-to-contain and time-to-close tracking, and a downloadable incident report. An alert can't be closed with required steps undone unless the analyst records why.
- **The lab's own code is held to the same standard.** A [STRIDE threat model](docs/threat-model.md), and on every push: the full test suite, Bandit static analysis with [every finding triaged](docs/security-checks.md), and pip-audit for vulnerable dependencies. CI also proves the scanner still sees the four planted flaws, so nothing real can hide behind a suppression.
- **Separated like a real company.** The shop, the security console and the lab controller are separate. Shop staff can't sign in to the SOC, and nobody on the website can turn security off.
- **Everything is evidence.** Every login, query, record view, block and lift is a structured event, exportable as JSON lines for SIEM tools.

## See it in action

From a recorded lab exercise, written up in the [incident report](docs/incident-report.md):
credential stuffing, an account takeover and points theft. Four alerts fired within 26
seconds, and the theft was contained 2 minutes 23 seconds after its alert.

| The attack on the vulnerable build | The same attack on the secure build |
|---|---|
| ![A rewards balance drained to −21,550 points](docs/images/exercise-drained.png) | ![The sign-in form frozen after five failures](docs/images/exercise-secure-frozen.png) |

| The risk model explaining a score of 100 | The attacker's next click after containment |
|---|---|
| ![Risk page with plain-language reasons](docs/images/soc-risk.png) | ![Access blocked page](docs/images/attacker-blocked.png) |

**Demo flow**
1. `python lab.py --mode vulnerable`, then attack FreshCart in one browser window.
2. In the SOC console, open the attacker's session timeline.
3. Click **Block session**, **Lock account** or **Freeze all redemptions**: the attacker is stopped mid-attack.
4. `python lab.py --mode secure` and repeat the attack: it fails from the first step.

## Limitations

Being clear about what this lab is not:

- **Lab only.** The vulnerable build must never be hosted. Both apps refuse connections from anywhere but the local computer.
- **Synthetic data.** All members, purchases and passwords are generated. Behaviour in a real loyalty program is messier, so anything tuned here would need retuning on real traffic.
- **One source address.** Every browser in the lab connects from 127.0.0.1, so IP-based lockout and blocking are blunt here. Real attackers rotate through many addresses, which is why secure mode also locks per account.
- **Detection measured on simulated behaviour.** The rule thresholds and the risk model's numbers come from synthetic traffic and synthetic incidents written by the same project. They show the method works, not how it would perform in a real shop, and real traffic would need retuning. The model still misses most account takeovers that look like an ordinary visit.
- **No multi-factor authentication or account recovery.** Real rewards apps need MFA and password reset flows; their absence is a gap, not a design choice.
- **Single-machine storage.** SQLite suits a lab. A production setup would use a server database and ship events to a central SIEM.
- **HTTPS assumed in production.** Secure cookies and some headers only take full effect over HTTPS, which the local lab doesn't use.
- **Docker setup not yet verified** end to end; running directly with Python is the tested path.

## Ethics

All attacks are run only against this lab, on my own computer, with generated data. Attack
techniques were learned in PortSwigger's Web Security Academy, which provides legal practice
targets. FreshCart is not a real company. Don't point any testing tool at a system you don't own
or have written permission to test.
