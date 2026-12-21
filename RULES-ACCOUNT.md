عبدالرحمن رباع — [github.com/abdoropa505-maker](https://github.com/abdoropa505-maker)

# Account rules — two

Version 1.0, December 2026. [العربية](RULES-ACCOUNT.ar.md)

## Where these come from

This family does not come from a code review. It comes from a real scan of one account's repositories on 20 December 2026: 22 repositories, the whole history rather than the last commit. The scan found at least one hosting account carrying backups (project files and assistant memory) with no second factor at all, so the only protection was a single password.

These rules are not about content or code. They are about **the account that holds the content**: if the account is taken, every other rule is worth nothing, because whoever took it can delete, change or read.

**What they do not cover:** the password itself and its strength, token management, and reviewing connected devices. The tool measures what can be measured from outside, and reports the rest as not measurable.

---

## 1. Work-bearing accounts use two-factor

**Where it comes from.** The scan found a hosting account carrying backups with no second factor.

**Rule.** A second factor (an authenticator app or a security key) is enabled on every account that carries a copy of the work, not a password alone.

**Why.** The second factor turns a stolen password from "a login" into "an attempt that needs something else you hold". A password leaks from a third place (another site that was breached, an email, a device); the second factor cuts that path.

**How it is measured.** `two_factor` from the GitHub API, read with `--online` and `GITHUB_TOKEN`, or by hand with `gh api user --jq .two_factor_authentication`. Verified when `two_factor = 1`.

**Limit.** It reads the state of the account whose token you hold. It says nothing about the other accounts that can push (that is rule 2).

**When it does not apply.** A throwaway account with access to no repository holding real work. Then the rule is not applied to the work account, and the honest verdict says so rather than switching it off for everyone.

---

## 2. Every push-capable account uses two-factor

**Where it comes from.** The same scan: the repositories carrying backups were open to one account only, so the next question is who else can push.

**Rule.** Every account with push or admin rights on the repository has a second factor, or the organisation itself enforces two-factor on all its members.

**Why.** The weakest account in the list is the weakest point of the repository. One account without a second factor that can push means the repository has no second factor, however well your own account is set up.

**How it is measured.** Three numbers:
- `push_accounts`: accounts with push or admin rights (`gh api repos/:owner/:repo/collaborators?affiliation=direct`).
- `org_requires_two_factor`: the organisation enforces it (`gh api orgs/:org --jq .two_factor_requirement_enabled`).
- `owner_two_factor`: the state of the owner account.

Verified when `org_requires_two_factor = 1`, or `push_accounts = 1` and `owner_two_factor = 1`.

**Limit.** GitHub does not publish the two-factor state of an account other than your own. So with more than one account and an unknown state, the tool returns **not measurable** and does not invent a number. The real fix is the organisation enforcing it, or reviewing each account by hand.

**When it does not apply.** A personal repository with one committer. Then the rule is measured on the owner account only, and `push_accounts = 1` is the normal state, not a problem.
