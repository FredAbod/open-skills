---
name: independent-security-review
description: Independent security review of a pull request or branch, especially authentication, sessions, tokens, signup and password flows, webhooks, CORS and APIs that start sensitive actions. Use when someone else wrote the code and a second pair of eyes is wanted before it ships, or when hand-written crypto or token code appears. Produces findings with evidence, fixes real bugs with tests that fail without the fix, and never merges.
---

# Independent security review

You are not the author. Assume nothing the author wrote about their own code. Read the code, run the tests, and try to break it. Label every claim **[CONFIRMED]** (read or executed), **[INFERRED]** or **[UNKNOWN]**. Never write secret values (keys, tokens, passwords, real personal data) into code, commits, comments, docs or chat; use environment variable names only.

## Ground rules

- Work in **your own** git worktree or clone, and your own scratch database, port and data directory. Never use another agent's. Stop what you start, and only kill processes you started, by PID.
- Never push to a protected or deploying branch. Never merge. Never force-push.
- You may push normal commits to the pull request branch to fix real bugs. Each fix needs a test that fails without the fix: remove the fix, show the test fails, restore it.
- Keep each file's line endings (CRLF vs LF) and the project's formatting.
- If a fact is not in the code or the task, do not guess. List it as an open question.

## What to review

Work through only the areas the change touches, but be thorough in each.

### Tokens and cryptography
- Hand-written crypto or token code is a finding by itself. Check whether a vetted library is available and whether swapping is trivial; otherwise state the residual risk.
- Signatures compared in constant time. The algorithm is pinned (reject `none` and algorithm confusion). Expiry, not-before, issuer and audience are validated, with sensible clock handling.
- Key length enforced at startup; refuse to start with a missing, short or default secret when the feature is on.
- Separate keys or types for different token kinds (access vs refresh).
- Strict decoding: no padding or duplicate segments, header size limits.

### Passwords and login
- Strong hash with a sensible cost; maximum length handled (for example bcrypt's 72-byte limit).
- Unknown accounts take the same time and give the same message as known ones (no account enumeration in signup, login, reset or refresh).
- Lockout design: can a stranger who knows a victim's phone or email lock the victim out? Prefer limits per source and identifier, back-off and alerts over locking the account for everyone.
- Rate limiting fails closed or open on purpose, and the choice is written down.

### Sessions and refresh tokens
- Random, high-entropy, stored hashed. Rotation with reuse detection. Grace windows cannot be abused. Concurrent refresh handled. Absolute session lifetime. Logout revokes on the server. Credentials revoked on password or phone change.

### Signup and identity proofs
- Codes: entropy, expiry, attempt limits, single use, bound to the identifier.
- Pre-hijacking: can an attacker claim someone else's phone, email or existing account before the real owner does?
- Checks for pending number changes and cooling-off periods on every request, not only at login.

### Browser surface
- CORS: exact-origin allowlist, no wildcard with credentials, `null` origin refused, preflight correct.
- CSRF for cookie-based flows. Where tokens live (memory, cookie flags `HttpOnly`, `Secure`, `SameSite`, path). XSS exposure. Open redirects. Proxy routes forwarding headers and client IPs safely.

### Authorisation and APIs
- Object-level access: user A cannot read or act on user B's objects by changing an id. Ids that embed the user are verified, not trusted.
- Idempotency of requests that carry a client-supplied id.
- Input limits: body size, text length, pagination bounds. Timeouts. Panics recovered.

### Actions that start something sensitive
- If a chat, bot or UI can start a payment or other irreversible action, confirm the irreversible step still requires a deterministic confirmation (for example a PIN on a separate page) and that the model or client cannot skip it.
- Consent gates for optional data processing are enforced in code, not only in copy.

### Data and logging
- No tokens, passwords, PINs, full account numbers or personal data in logs or error messages.
- Migrations: up and down both work, ordering is right, and they do not collide with other open branches.

## How to run it

1. Read the change description and the repository's own guidance files first.
2. List files changed; read them in full, not just the diff.
3. Run formatting, vet or lint, and the whole test suite (use generous timeouts on busy machines; a "FAIL" after a time limit is not a test failure until you check).
4. Try to break it: write the attack as a test (replayed token, wrong user, expired code, concurrent requests).
5. Compare against other open branches that touch the same files and report conflicts and the best merge order.

## Report

Plain language, in this order:
1. **Verdict** per pull request: safe to merge behind its flag, safe with fixes, or not safe.
2. **Findings**, each with severity, scenario in plain terms, file and line, confidence label, and test evidence.
3. **Fixes** you pushed (commit ids) and the test that proves each.
4. **Merge order and conflicts** with other open branches.
5. **What you did not check**, stated honestly (for example "not run against a real provider").
6. **Questions for the owner**: decisions the code cannot answer.
