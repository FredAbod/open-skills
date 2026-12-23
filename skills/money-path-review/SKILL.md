---
name: money-path-review
description: "Review code that moves or records money: payments, webhooks, wallets, ledgers, holds, transfers, payouts, commissions, subscriptions, invoices, refunds, or anything that happens after a payment (such as issuing a product). Use for any change to such code, and when asked whether it is safe to ship. Traces what happens when each step fails, then reports findings with evidence."
---

# Money path review

Trace what happens when each step fails, not only when it works. Label every finding **[CONFIRMED]** (you read the code or ran it), **[INFERRED]** (reasoned from the code, not executed) or **[UNKNOWN]** (cannot be known from the repository), and say whether any code was executed. Never print secrets, keys, tokens or real customer data; refer to environment variable names and file locations only.

## 1. Find the money paths

Before reviewing, list every place the change touches money. Search for:
- payment-provider webhooks and the handlers behind them
- wallet, ledger and balance code; holds and reservations; reversals and refunds
- transfers, payouts, scheduled or recurring debits, auto-sweeps, batch operations
- subscriptions, renewals, invoices, fees, commissions
- anything that happens *because* a payment arrived (issuing a policy, unlocking a plan, sending goods)
- background jobs, queues, schedulers and sweepers that touch the above

Also list every **outgoing** path separately. Limits and checks that exist on one path are often missing on a newer one.

## 2. Questions to answer for the change

1. **Duplicate delivery.** If the webhook or request arrives twice, does money move once? Is there a unique key, and is it enforced by the database (not only by an in-memory check)?
2. **Lost delivery.** If processing fails, does the provider get a non-2xx so it retries? If it was told 200 first, what recovers the payment?
3. **Store first.** Is the raw event stored before it is processed, deduplicated by the provider's event id, and processed from storage? Is the signature verified over the raw body, in constant time, before anything is trusted?
4. **Swallowed errors.** Is any error discarded (`_ =`, an empty catch, a log-and-continue) or treated as "already handled" without checking it really was a duplicate?
5. **Atomicity.** Are the money write and its side effects in one transaction? A queue enqueue inside a SQL transaction is not atomic with it. What happens if the process dies between two steps?
6. **Unknown outcomes.** After a timeout from the provider, what happens? A hold should be released only on a definite refusal, and something must later resolve the unknown case.
7. **Stuck states.** List every intermediate status (`pending`, `executing`, `running`, holds). What moves each one on after a crash? Is there a sweeper, and does reconciliation see it?
8. **Concurrency.** Can two requests pass the same limit check at once (balance, daily cap, one-time token)? Is there a row lock, a conditional update or a unique constraint, and is there a test that would fail without it?
9. **Exactly-once schedules.** For scheduled or recurring work, is there a key per run (for example `schedule:<id>:<due-time>`) so a retry or a second worker cannot run it twice?
10. **Amounts.** Integer minor units everywhere (no floats)? Units agree with the provider (kobo vs naira, cents vs dollars)? Currency checked? Fees read from one source of truth, not hard-coded? Rounding stated and tested?
11. **Ledger integrity.** Does every movement have balanced entries? Can a refund or reversal return a different amount from what was taken? Does reconciliation compare the right things?
12. **Limits and checks on every path.** Are limits, fraud checks, cooling-off rules, authentication steps (PIN, OTP) applied on this path too, in the same order, not only on the path they were written for?
13. **Authorisation.** Can user A touch user B's account, mandate, schedule, invoice or transfer by guessing an id? Are answers to a confirmation prompt bound to the right user and not expired or replayable?
14. **Tests that cannot fail.** Do tests stub the very thing under review? For each fix, remove it and confirm a test fails. Say which tests you proved this for.
15. **Customer message.** Does what the customer is told match what happened? Could they be told something false about real money?
16. **Rollback and kill switch.** Can this be switched off without a release? What happens to work in flight when it is?
17. **Logging.** No full account numbers, tokens, PINs or personal data in logs or error messages.
18. **Test mode vs live.** No code path defaults to live keys or a live base URL; test keys are used where the task says so.

## 3. Report

For each finding give:
- the scenario in plain terms: what the customer sees, and where the money ends up
- the file and line
- severity, ordered by money at risk
- confidence label ([CONFIRMED], [INFERRED], [UNKNOWN])
- how it could be tested, and the test you wrote if you fixed it

If you find nothing, say exactly what you traced and what you did not (for example "I did not run the code against the real provider").

## Rules while reviewing

- Do not assume. If a fact is not in the code or the task, list it as an open question rather than filling the gap.
- Do not merge, deploy or push to a protected branch yourself. Open a pull request and say what a human must check.
- When you fix a bug, write a test that fails without the fix and show that it does.
