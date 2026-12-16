# Open skills for coding agents

Two reusable review skills, written as plain `SKILL.md` files that work with Cursor, Claude Code and other agents that load skills from a folder.

| Skill | Use it when |
|---|---|
| [`money-path-review`](skills/money-path-review/SKILL.md) | Code moves or records money: payments, webhooks, wallets, ledgers, transfers, subscriptions, refunds |
| [`independent-security-review`](skills/independent-security-review/SKILL.md) | Someone else's pull request touches sign-in, tokens, sessions, signup, webhooks, CORS or sensitive APIs |

## Install

Copy the skill folder into your agent's skills directory:

- Claude Code (project): `.claude/skills/<skill-name>/SKILL.md`
- Claude Code (personal): `~/.claude/skills/<skill-name>/SKILL.md`
- Cursor: `.cursor/skills/<skill-name>/SKILL.md` (or your personal Cursor skills folder)

Then ask: "Run the money-path-review skill on this branch" or "Run the independent-security-review skill on PR 15".

## What they do not do

- They do not replace a human reviewer or a penetration test.
- They never merge or deploy; they report, and they fix real bugs with a test that fails without the fix.
- Findings are labelled `[CONFIRMED]`, `[INFERRED]` or `[UNKNOWN]` so you can see what was verified.

## Licence

MIT. See [LICENSE](LICENSE).
