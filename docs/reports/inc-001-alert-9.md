# Incident report: alert #9, Abnormal points redemption

Generated 20 Dec 2026 16:26 by Demo Analyst from the Loyalock SOC console.
Lab environment with synthetic data: FreshCart is a fictional supermarket.

## Summary

| | |
|---|---|
| Detection | LL-007: Abnormal points redemption |
| Severity | high |
| MITRE ATT&CK | T1657 Financial Theft |
| Status | resolved |
| Owner | analyst |
| First seen | 20 Dec 2026 16:15:29 |
| Last seen | 20 Dec 2026 16:15:32 |
| Hits | 2 |
| Source address | 127.0.0.1 |
| Session | e79d465d4d35 |
| Acknowledged | 2 min 3 s after the alert |
| Contained | 2 min 23 s after the alert |
| Closed | 8 min 35 s after the alert |

More than 5 vouchers in one request, or more than 10,000 points redeemed from one account within 24 hours.

Details: account: demo.member@example.com; vouchers: 5; points last 24h: 20000

## Response

Points are leaving an account faster than normal shoppers spend them. 7 of 7 playbook steps done, 5 of 5 required.

### Investigate

- [x] Review the account's recent redemptions. (required) Done by analyst, 20 Dec 16:17:32.
- [x] Check whether the account signed in after failed attempts, or from an unusual place. Done by analyst, 20 Dec 16:19:17.

### Contain

- [x] Freeze all redemptions (lockdown) if theft is ongoing. (required) Done by analyst, 20 Dec 16:17:52.
- [x] Lock the rewards account. Done by analyst, 20 Dec 16:18:17.

### Recover

- [x] Restore the member's points and ask them to reset their password. (required) Done by analyst, 20 Dec 16:23:24.
- [x] Lift the lockdown once the account is locked and no other account shows the same pattern. (required) Done by analyst, 20 Dec 16:23:24.

### Close

- [x] Write up what happened, what you did and anything left open. (required) Done by analyst, 20 Dec 16:24:04.

### Containment

- Block #3: redemptions all, placed by analyst at 20 Dec 16:17:52, lifted by analyst at 20 Dec 16:23:24.
- Block #4: member account demo.member@example.com, placed by analyst at 20 Dec 16:18:17, still active.

## Analyst notes

- 20 Dec 16:24, analyst: Account taken over with a leaked password after a credential-stuffing run, then drained below zero. Redemptions frozen, account locked. Points to be restored and the member asked to reset their password.

## Related events

Up to 25 of the most recent events from the session, oldest first.

| Time | Event | Portal | Actor | Target | Outcome |
|---|---|---|---|---|---|
| 20 Dec 16:15:06 | db.query | rewards |  |  | success |
| 20 Dec 16:15:06 | auth.login | rewards | k.ellison@example.com |  | failure |
| 20 Dec 16:15:09 | db.query | rewards |  |  | success |
| 20 Dec 16:15:09 | auth.login | rewards | r.moyo@example.com |  | failure |
| 20 Dec 16:15:12 | db.query | rewards |  |  | success |
| 20 Dec 16:15:12 | auth.login | rewards | carrie.zamora996@example.com |  | failure |
| 20 Dec 16:15:16 | db.query | rewards |  |  | success |
| 20 Dec 16:15:16 | auth.login | rewards | j.tran@example.com |  | failure |
| 20 Dec 16:15:19 | db.query | rewards |  |  | success |
| 20 Dec 16:15:19 | auth.login | rewards | p.osei@example.com |  | failure |
| 20 Dec 16:15:22 | db.query | rewards |  |  | success |
| 20 Dec 16:15:22 | auth.login | rewards | demo.member@example.com |  | failure |
| 20 Dec 16:15:26 | db.query | rewards |  |  | success |
| 20 Dec 16:15:26 | auth.login | rewards | demo.member@example.com |  | success |
| 20 Dec 16:15:26 | db.query | rewards | demo.member@example.com |  | success |
| 20 Dec 16:15:26 | db.query | rewards | demo.member@example.com |  | success |
| 20 Dec 16:15:26 | rewards.redeem | rewards | demo.member@example.com | 1 | success |
| 20 Dec 16:15:26 | db.query | rewards | demo.member@example.com |  | success |
| 20 Dec 16:15:29 | db.query | rewards | demo.member@example.com |  | success |
| 20 Dec 16:15:29 | rewards.redeem | rewards | demo.member@example.com | 1 | success |
| 20 Dec 16:15:29 | db.query | rewards | demo.member@example.com |  | success |
| 20 Dec 16:15:32 | db.query | rewards | demo.member@example.com |  | success |
| 20 Dec 16:15:32 | rewards.redeem | rewards | demo.member@example.com | 1 | success |
| 20 Dec 16:15:32 | db.query | rewards | demo.member@example.com |  | success |
| 20 Dec 16:18:17 | security.blocked | rewards | demo.member@example.com | demo.member@example.com | denied |
