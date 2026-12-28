# Threat model

What FreshCart's loyalty program has worth attacking, who would attack it, how, and
what Loyalock does about each threat: prevent it in the secure build, detect it in the
SOC, and respond to it with a playbook. Threats are grouped with STRIDE.

The scope is the lab as built: one machine, fictional data, both apps bound to local
addresses. The [residual risks](#residual-risks) section says what isn't covered.

## What's worth protecting

| Asset | Why it matters |
|---|---|
| Member personal information | Names, emails, dates of birth, addresses and card numbers. Exposure can be an eligible data breach under Australia's Notifiable Data Breaches scheme. |
| Points balances | Points are money: 2,000 points is a $10 voucher. Stolen points are financial theft. |
| Staff accounts and sessions | A staff login opens member records. |
| The security log | The evidence for every investigation. If it can't be trusted, nothing in the SOC can. |
| SOC access | Analysts can block anyone and read everything. |

## Who might attack it

| Actor | Starting point | Typical goal |
|---|---|---|
| Outside attacker | A list of emails and passwords leaked from another site | Take over rewards accounts, drain points |
| Outside attacker | The public sign-in and search pages | Inject SQL to dump the member table |
| Curious or malicious staff | A valid staff login | Look up people they know, harvest records |
| Checkout staff | A low-privilege staff login | Reach records their role doesn't allow |

## Data flow and trust boundaries

```mermaid
flowchart LR
    B([Browser: shopper, staff or attacker]) -- "untrusted input<br/>trust boundary" --> FC
    subgraph Machine["One machine (127.0.0.1 only)"]
        FC[FreshCart<br/>staff portal + rewards app] -- "parameterised queries<br/>(secure build)" --> DB[(Shop database)]
        FC -- "structured events" --> SS[(Security store<br/>+ events.jsonl)]
        FC -. "checks blocks on<br/>every request" .-> SS
        SOC[Loyalock SOC] -- "reads, triages,<br/>places blocks" --> SS
        CLI[lab.py<br/>command line only] -- "sets the build mode" --> SS
    end
    A([Analyst]) -- "separate login<br/>trust boundary" --> SOC
```

- **Browser to FreshCart.** Everything from the browser is untrusted: form fields, the
  voucher count, the member ID in the address. The secure build validates it on the
  server; the vulnerable build trusts it, on purpose.
- **FreshCart to the shop database.** The secure build sends values as bound
  parameters, and member searches use a read-only connection.
- **FreshCart to the security store.** FreshCart only appends events and reads blocks.
  It can't change alerts or lift a block.
- **Analyst to SOC.** Separate accounts from FreshCart staff, always the hardened
  build, whatever mode FreshCart is in.
- **Lab controller.** The build mode can only be changed from the command line, never
  from a web page, so an attacker can't switch FreshCart to the vulnerable build.

## Threats and controls (STRIDE)

| | Threat | In FreshCart | Prevent (secure build) | Detect | Respond |
|---|---|---|---|---|---|
| **S**poofing | Credential stuffing | Leaked emails tried on the rewards sign-in | Hashed passwords, lockout per address and per account, a frozen sign-in form, the same message for every failure | LL-004 many accounts, LL-002 honey account, LL-009 risk model | Playbooks LL-004 and LL-002: check for successes, lock accounts, block the source, ask for password resets |
| | Password guessing | Many passwords against one staff account | Same as above | LL-003 failed-login burst | Playbook LL-003 |
| | Session theft | Reading the session cookie with script | HttpOnly and SameSite cookies, the session renewed at sign-in, and refused by the server after sign-out | Session timeline in the SOC | Block the session |
| **T**ampering | SQL injection | Input that rewrites the search or sign-in query | Parameterised queries, input length limits, a read-only connection for searches | LL-005 injection indicators, LL-001 canary records | Playbook LL-005 |
| | Forged requests | Another site making a signed-in user redeem points | CSRF tokens on every form | Rejected requests are logged | |
| | Points manipulation | Sending a huge voucher count | Server-side limits: 1 to 5 vouchers, balance check, 10,000 points a day | LL-007 abnormal redemption, LL-009 | Playbook LL-007: freeze redemptions, restore points |
| **R**epudiation | "I didn't do that" | A staff member denies opening records | Structured events for every sign-in, search, view and redemption, with request and session IDs | Record access page, session timelines | Incident report download |
| | An analyst covering tracks | Quietly lifting a block | Every block, lift, triage change and playbook step is itself an event | Audit trail in the SOC | |
| **I**nformation disclosure | Insider harvesting | A manager opening hundreds of profiles | Data minimisation: card numbers masked to the last 4 digits in search results and profiles; no dates of birth or passwords on profiles | LL-006 bulk access, LL-001 canary, LL-009 for slower harvesting | Playbook LL-006, including the data-breach assessment |
| | Account enumeration | Error messages that confirm an email exists | One message for every sign-in failure | LL-004 | |
| | Leaky errors | Database errors shown to the user | Generic error pages; detail only in the log | LL-005 | |
| **D**enial of service | Sign-in flood | Thousands of attempts | Lockout per address and per account | LL-003, LL-004 | Block the source |
| | Lockout abuse | Locking a real member out on purpose | Lockouts expire after 5 minutes | LL-003 | See residual risks |
| **E**levation of privilege | Role bypass | Checkout staff opening full profiles by changing the address | Role checks on the server for every profile | LL-008 repeated denials | Playbook LL-008 |
| | Switching off security | Flipping FreshCart to the vulnerable build | The mode can only be set from the command line | `lab.mode_change` events | |

## Lab safety controls

The vulnerable build is a real, exploitable application, so the lab itself is treated
as a hazard:

- Both apps refuse any connection that isn't from this computer, whatever address they
  listen on.
- All data is fictional, generated from fixed seeds. There are no real customers.
- The vulnerable build shows a red banner on every page, and the lab starts in the
  secure build.
- Nothing about the vulnerable build is hosted online. A public showcase, if any, only
  ever shows recorded results.

## Found while writing this

Working through the information-disclosure row showed that the secure build's member
search still listed full card numbers, although profiles masked them. Search results
now show only the last 4 digits; the vulnerable build keeps the full number as one of
its planted flaws.

## Residual risks

What the design doesn't cover, and what a real deployment would add:

| Risk | Why it remains | What a real deployment would do |
|---|---|---|
| No multi-factor authentication | Out of scope for the lab | MFA for staff and analysts at least |
| Lockout abuse against real members | Any lockout can be triggered by someone else | Add step-up checks (a CAPTCHA or email code) before a hard lockout |
| The security log sits on the same machine | Someone with control of the host could edit it | Forward `events.jsonl` to a separate SIEM as events happen |
| Slow attacks spread over many addresses | Rules and the risk model look at one source at a time | Correlate across sources and longer windows |
| Account takeover that looks like an ordinary visit | The risk model catches about one in six of these, and no rule does | Device fingerprinting, new-location checks, confirmation before large redemptions |
| Fake member passwords come from a seeded generator | Keeps labs reproducible | Never generate real credentials this way |
| No HTTPS in the lab | Local only | TLS everywhere, with Secure cookies (already set when `LOYALOCK_HTTPS` is on) |
| One analyst can do everything | A small lab | Separate duties, approvals for the biggest actions such as a full lockdown |
