# Incident report INC-001: rewards account takeover and points theft

| | |
|---|---|
| Type | Lab exercise in Loyalock. FreshCart and all its data are fictional. |
| Date | Sunday 20 December 2026, 16:15 to 16:26 (Melbourne time, AEDT) |
| Build under attack | Vulnerable build, then the secure build to verify the fixes |
| Severity | High: financial loss and a confirmed account takeover |
| Status | Contained and closed; follow-ups below |

## Summary

A single source worked through a list of six email addresses on the FreshCart Rewards
sign-in. The vulnerable build's error messages told the attacker which emails belonged to
real members, and one of them, `demo.member@example.com`, opened with its second
password. Within six seconds of signing in, the attacker redeemed 30,000 points in three
requests, taking the account to −21,550 points.

The SOC raised four alerts, the first 6 seconds after the first attempt. The analyst froze
all redemptions and locked the account 2 minutes 23 seconds after the theft alert, and
the attacker's next request was refused. The same steps against the secure build failed:
every sign-in got the same answer, and the form froze after the fifth failure.

![The member's balance after three redemptions on the vulnerable build](images/exercise-drained.png)

## Impact

| | |
|---|---|
| Accounts taken over | 1 (`demo.member@example.com`) |
| Points redeemed | 30,000 (three redemptions of 5 × $10 vouchers, $150 in total) |
| Balance afterwards | −21,550 points, which the vulnerable build allowed |
| Emails confirmed as members by the error messages | 2 of 6, including a honey account |
| Member records read | Only the victim's own account page |
| Other accounts redeemed from | None |

## Detection

| Time | Alert | Raised by | Delay | What it saw |
|---|---|---|---|---|
| 16:15:12 | #7 Login attempt on a honey account | Rule LL-002 (high) | 6 s after the first attempt | A sign-in for `carrie.zamora996@example.com`, a trap account no real member uses |
| 16:15:19 | #8 Many accounts tried from one source | Rule LL-004 (high) | 13 s | Five different accounts failing from one address in 10 minutes |
| 16:15:29 | #9 Abnormal points redemption | Rule LL-007 (high) | On the second redemption | 20,000 points in 24 hours, over the 10,000 limit |
| 16:15:32 | #10 Unusual behaviour, risk 99.8 | Risk model LL-009 (medium) | On the third redemption | 30,000 points redeemed in the same hour as failed sign-ins (normally none); 10 actions in one minute (normally up to 2) |

Four independent signals fired within 26 seconds of the first attempt. The honey account
was the earliest: one attempt was enough, because nobody legitimate ever uses it.

## Timeline

All times AEDT, from the lab's event log.

| Time | Who | What |
|---|---|---|
| 16:15:06 | — | FreshCart switched to the vulnerable build for the exercise |
| 16:15:06 | Attacker | First sign-in attempt: "There's no FreshCart Rewards account with that email." |
| 16:15:12 | Attacker | Third attempt, a honey account: "Incorrect password for this account." The message confirms the account exists. |
| 16:15:12 | SOC | Alert #7, honey account |
| 16:15:19 | SOC | Alert #8, many accounts from one source |
| 16:15:22 | Attacker | Wrong password for `demo.member`; again the message confirms the account is real |
| 16:15:26 | Attacker | Signs in to `demo.member` with the second password |
| 16:15:26 to 16:15:32 | Attacker | Three redemptions of 10,000 points each |
| 16:15:29 | SOC | Alert #9, abnormal redemption |
| 16:15:32 | SOC | Alert #10, risk model |
| 16:16:52 | Analyst | Opens alert #9 first, because money is still at risk |
| 16:17:32 | Analyst | Reviews the account's redemptions: three in six seconds |
| 16:17:52 | Analyst | **Freezes all redemptions** from the playbook |
| 16:18:17 | Analyst | **Locks the rewards account** |
| 16:18:17 | Attacker | Next request refused: "Access blocked" |
| 16:19:17 | Analyst | Session timeline: failed sign-in, then success, from the same source. Account takeover confirmed. |
| 16:21:03 | Analyst | Alert #8: lists the six accounts tried, one succeeded |
| 16:22:23 | Analyst | Alert #7: escalates. A honey account's email only exists in FreshCart's database, so the attacker's list came from FreshCart member data. |
| 16:23:24 | Analyst | Lifts the redemption freeze: the account is locked and no other account shows the pattern |
| 16:24:04 to 16:26:05 | Analyst | Closes the four alerts with notes |
| 16:26:05 | — | FreshCart switched to the secure build to verify the fixes |
| 16:26:05 to 16:26:14 | Attacker | Five more emails tried; each gets "Email or password is incorrect." After the fifth, the form freezes for 5 minutes. |
| 16:26:14 | SOC | Alert #11, many accounts from one source: detection still works when prevention does |

## Response

Handled with the playbooks for each alert. For the theft alert (#9) all 7 steps were done:

| Phase | Action |
|---|---|
| Investigate | Reviewed the redemptions; confirmed the takeover on the session timeline |
| Contain | Froze all redemptions, then locked the rewards account |
| Recover | Points to be restored and the member asked to reset their password; the freeze lifted once the account was locked |
| Close | Note written; incident report downloaded |

| Alert #9 | Time after the alert |
|---|---|
| Acknowledged | 2 min 3 s |
| Contained | 2 min 23 s |
| Closed | 8 min 35 s |

The many-accounts alert (#8) was closed with one step skipped: blocking the source
address. In the lab every browser shares 127.0.0.1, so a block would have locked out
everyone; the closing note records that.

![The theft alert's playbook after containment](images/soc-playbook.png)

## Root cause

The attack chained four weaknesses in the vulnerable build:

1. **Account enumeration.** Different messages for "no such email" and "wrong password"
   told the attacker which emails were members, so the list could be narrowed before
   any password guessing.
2. **No lockout.** Six failures from one source, and the attacker could keep going.
3. **Redemptions trusted the browser.** No balance check and no daily limit, so one
   account could be drained below zero in seconds.
4. **A reused password.** The member's password was on the attacker's list. That's
   outside FreshCart's control, which is why the first three matter.

## Verification on the secure build

The same sign-in attempts against the secure build:

- Every failure got the same message, "Email or password is incorrect", so nothing
  about which emails are members leaked.
- The fifth failure froze the form for 5 minutes, with a countdown.
- Detection still fired (alert #11), so the SOC sees attempts even when they fail.

![The secure build's sign-in after five failures](images/exercise-secure-frozen.png)

Redemptions weren't repeated in this exercise. The secure build's limits (1 to 5
vouchers per request, a balance check and 10,000 points a day) are covered by the
automated tests.

## What went well

- Four separate detections, by three rules and the risk model, all within 26 seconds.
- The honey account caught the attack before any account was compromised.
- Containment worked on the vulnerable build: the attacker was stopped at the next
  request, without taking FreshCart offline.
- The playbook kept recovery on the list: the freeze was lifted deliberately, not
  forgotten.

## What didn't

- **1 minute 40 seconds passed between the first alert and the analyst opening one.**
  Alerts only appear in the console; nobody is notified.
- **Damage was done before containment.** All three redemptions happened within six
  seconds of sign-in, faster than any person can respond. Only prevention (the secure
  build's limits) or an automatic response stops that.
- **The source couldn't be blocked** in the lab, because every browser shares one address.
- **Restoring points is manual.** The SOC has no tool for it, so the step was recorded
  as a decision rather than done.

## Follow-ups

| # | Action | Why |
|---|---|---|
| 1 | Notify the on-call analyst when a high alert fires (email or chat webhook) | Closes the 1 min 40 s gap |
| 2 | Freeze an account's redemptions automatically when LL-007 fires, pending review | Points leave faster than a person can react |
| 3 | Add a points-restore action to the SOC, with an audit event | Recovery shouldn't depend on another system |
| 4 | Ask for a one-time code before redemptions above a threshold, or after failed sign-ins | Stops a takeover turning into theft |
| 5 | Treat a honey-account hit as a possible data breach and start a Notifiable Data Breaches assessment | The list came from FreshCart member data |

## How the exercise was run

Two browser sessions against the local lab: one played the attacker, using only the
normal sign-in and redeem forms, and one played the analyst, working at a human pace in
the SOC. The lab had 60 days of simulated normal traffic and a risk model that had
passed its validation gate. To repeat it, see the demo flow in the README.

The SOC's own generated report for the theft alert is in
[reports/inc-001-alert-9.md](reports/inc-001-alert-9.md).
