عبدالرحمن رباع — [github.com/abdoropa505-maker](https://github.com/abdoropa505-maker)

# Secrets rules — three

Version 1.0, December 2026. [العربية](RULES-SECRETS.ar.md)

## Where these come from

This family comes from the same real scan, on 20 December 2026: 22 repositories, the whole history, every commit rather than the last state. The scan looked for AWS, Google, OpenAI, Anthropic, Stripe, Slack, Telegram, Hugging Face and Groq keys, GitHub tokens, private keys, database connection strings, `password` and `token` assignments, JWTs and Bearer tokens.

**Result:** zero real secrets across all repositories. What turned up was two placeholder values in an open-source project (a repeated hex string in a test file) and a personal email address visible as the author in two public repositories.

So these rules are not written because something happened. They are written so that the state stays as it is, and so that the first incident is handled in the right order.

**What they do not cover:** a secret stored somewhere else (host settings, CI variables, the machine), and the strength of the key itself. The tool reads what is in the repository and its history.

---

## 1. No secret in commit history

**Where it comes from.** The scan checked the whole history against known patterns and found zero.

**Rule.** No key, token, password or connection string in the code or in the commit history, including files that were removed later.

**Why.** A file removed by a new commit stays in the history. `git rm` does not delete, it buries. Anyone with a copy of the repository (a fork, a clone, a cache at the host) still has the old file.

**How it is measured.** `secrets_found` from a scan of `git log -p --all` with the tool's patterns. The numbers beside it:
- `commits_scanned`: how many commits were actually read.
- `placeholders_ignored`: values that look like placeholders (repeated characters, or containing `example`/`dummy`) counted as placeholders, not secrets, and reported as a number rather than hidden.
- `history_truncated`: the scan stopped at the byte cap. If 1, the verdict is "not measurable" until you raise the cap with `--history-cap`.

Verified when `secrets_found = 0` and `history_truncated = 0`.

**Limit.** The patterns do not catch a secret in an unusual format or split across two lines, and files uploaded as an archive (zip) or media are not read from inside. The rule lowers the chance, it does not guarantee zero.

**When it does not apply.** A project that is not a git repository: "not measurable", because there is no history.

---

## 2. No personal email as author in a public repository

**Where it came from.** The scan found a personal email visible as the author in two public repositories. That address is fixed in the history, tied to every commit, and anyone can collect it from the public repository.

**Rule.** A public repository's commits carry a no-reply address (`users.noreply.github.com`), not a personal email.

**Why.** A public repository is a public index. The email inside it is collected by bots and used for phishing and for linking the account to other accounts. One line in `git config` prevents it at no cost.

**How it is measured.** `personal_author_emails` (author emails that are not no-reply) plus `repo_visibility`. Verified when the repository is public and `personal_author_emails = 0`, or the repository is private (the rule is required in principle and needs no action).

**The fix.** `git config user.email "<id>+<user>@users.noreply.github.com"`, and "Keep my email private" in GitHub settings.

**Limit.** The change applies to new commits. Old history does not change, and if you count that as an incident, its fix is rule 3: revoke first, rewrite history after.

**When it does not apply.** A private repository with no public access: the verdict is "verified" because the condition does not hold, and the tool says that reason in words.

---

## 3. Revoke the secret before rewriting history

**Where it came from.** The order below is what decides whether a secret was actually revoked. Removing it from the history is not a revocation: the key is still valid at the service, and anyone holding a copy of the repository can still use it.

**Rule.** The moment a secret is found, it is revoked at the service that issued it (rotate/revoke), and only then removed from the git history. The order is not a detail; it is the difference between a dead secret and a live one.

**Why.** Rewriting history is an operation on the repository; revocation is an operation on the service. Do the second one first, and the secret is still live at the moment you think you are done.

**How it is measured.** An incident log in `SECURITY-INCIDENTS.md`: each incident carries a `- revoked at: <date>` line. The numbers are `incidents` and `incidents_without_revocation`. Verified when every recorded incident has a revocation before the history-removal line.

**Limit.** The tool reads the log; it does not check the service to see that the key is really dead. The log is written evidence, which is the most that can be measured automatically without trying the key (and trying it is itself dangerous).

**When it does not apply.** Before the first incident: the rule is not measurable, and no empty log is created to make it green. The log starts with the first real incident.
