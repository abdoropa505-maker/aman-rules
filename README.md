عبدالرحمن رباع — [github.com/abdoropa505-maker](https://github.com/abdoropa505-maker)

# Safety rules — three families, one measurement tool

Version 1.0, December 2026.

Fifteen rules for keeping a code repository, the accounts behind it, and its secrets from losing work or leaking it, plus a sixteenth for the record itself. Every rule has a number, and one tool (`measure.py`) produces all of them, so a number from one project can be compared with a number from another.

- [Code rules — ten](RULES.md) · [قواعد الكود بالعربي](RULES.ar.md)
- [Account rules — two](RULES-ACCOUNT.md) · [قواعد الحساب بالعربي](RULES-ACCOUNT.ar.md)
- [Secrets rules — three](RULES-SECRETS.md) · [قواعد الأسرار بالعربي](RULES-SECRETS.ar.md)
- [The written record and the witness](RULES-LEDGER.md) · [السجل والشاهد](RULES-LEDGER.ar.md)
- [العربية](README.ar.md)

## The scope in one line

Every rule here has a **failure it prevents**, a **measurement**, and **one command that fixes it**. No rule is written to fill a table.

| Family | Verified | Broken | Not measurable |
|---|---|---|---|
| Code | 5 | 1 | 4 |
| Account | 0 | 0 | 2 |
| Secrets | 1 | 0 | 2 |
| Record and witness | 1 | 0 | 0 |
| **Total** | **7** | **1** | **8** |

What is broken is written here instead of hidden: the commits made before this repository had a signing key are still unsigned, so the signing rule stays broken until the signed ones outnumber them. The mirror rule is not measurable from inside the repository: a clone sees one host, so the second host is passed at run time with `--mirrors=<host>` and nothing about it is written into the repository. The record-and-witness rule no longer waits on a human review inside the repository: its witness is a number the tool shows and does not judge, so the record and the guarantee carry that verdict.

**What the tool does not measure:** the quality of content, the strength of a password, and human review. That is deliberate: a number that cannot be measured is reported as **not measurable**, with the command that checks it by hand.

## Run everything with one command

```bash
make all
```

It runs the tests, then measures this repository against itself, then runs the real sample. No `pip install`: standard Python 3 only (3.10 and above).

## How to use the tool

```bash
python3 measure.py /path/to/project              # the full table, three families
python3 measure.py /path/to/project --json       # the same measurement, for machines
python3 measure.py /path/to/project --family secrets   # one family only
python3 measure.py /path/to/project --online     # + account state and visibility from GitHub
```

`--online` needs `GITHUB_TOKEN` in the environment, and reads: branch protection, the two-factor state of the account, the accounts that can push, and whether the repository is public. Without it, the account rules and one secrets rule come back "not measurable" with the command that checks them by hand.

`--history-cap` sets the maximum bytes read from git history in the secrets scan (default 60 MB). Above that, the verdict becomes "not measurable" and the text says so.

The tool is **one** on purpose. Not one tool per family, so that numbers stay in the same units and projects can be compared.

## What it measures

### Code rules

| # | Rule | Numbers | Verified when |
|---|---|---|---|
| 1 | Independent redundancy from day one | `remotes`, `remote_hosts` | two independent hosts or more |
| 2 | Every commit signed and attributed | `commits`, `commits_signed`, `signed_ratio`, `authors`, `unattributed_commits` | every commit signed and its author known |
| 3 | Verified by execution | `test_files`, `test_lines`, `source_lines`, `ci_runs_tests`, `tests_import_repo_code` | tests import the real code and CI runs them |
| 4 | One canonical pinned version | `lockfiles`, `dependencies`, `exact_pins`, `exact_ratio`, `tags`, `latest_tag` | exact pins 100% + lockfile + tag |
| 5 | Fingerprinted artifacts | `binaries`, `binaries_without_hash`, `checksum_files` | no binary committed without a fingerprint |
| 6 | Release authorization | `codeowners`, `signed_tags`, `tags`, `branch_protection`, `release_workflow` | CODEOWNERS + branch protection + signed tags |
| 8 | Supply-chain score | `workflows`, `unpinned_actions`, `scorecard_score`, `scorecard_pinned_dependencies`, `scorecard_branch_protection` | every `uses:` pinned to a SHA and the score above the threshold |
| 9 | Input, authorization and logging checks | `injection_sinks`, `workflows_without_permissions`, `secret_logging_hits`, `cwe_patterns_checked`, `cwe_allowlisted`, `source_files_scanned` | no unexcused sink and a least-privilege `permissions:` on every workflow |
| 10 | Agent actions declared and gated | `agent_actions_declared`, `high_impact_actions`, `high_impact_without_approval`, `high_impact_without_log`, `ungated_high_impact` | every high-impact action declared, approved and logged |
| 11 | An untested backup is not a backup | `restore_log_entries`, `last_restore_age_days`, `last_restore_result`, `offsite_restore` | a successful restore, recent, taken from another host |

Rule numbers are stable identifiers: they are the ids in the JSON, and 7 is reserved so that no number ever changes meaning between releases.

### Account rules

| # | Rule | Numbers | Verified when |
|---|---|---|---|
| 1 | Work-bearing accounts use two-factor | `two_factor` | `two_factor = 1` |
| 2 | Every push-capable account uses two-factor | `push_accounts`, `org_requires_two_factor`, `owner_two_factor` | the organisation enforces it, or one account can push and it has two-factor |

### Secrets rules

| # | Rule | Numbers | Verified when |
|---|---|---|---|
| 1 | No secret in commit history | `secrets_found`, `commits_scanned`, `placeholders_ignored`, `history_truncated` | zero secrets and the whole history scanned |
| 2 | No personal email as author in a public repository | `author_emails`, `personal_author_emails`, `repo_visibility` | public repository with no personal email, or a private repository |
| 3 | Revoke the secret before rewriting history | `incidents`, `incidents_without_revocation` | every incident in `SECURITY-INCIDENTS.md` records a revocation |

### Rule 7 — the record and the witness

| # | Rule | Numbers | Verified when |
|---|---|---|---|
| 7 | The written record and the witness | `recorded_entries`, `unrecorded_changes`, `chain_append_only`, `message_quality_ratio`, `register_coverage`, `ci_configs`, `machine_witness`, `verifier_entry_point`, `human_witness`, `binaries_without_hash`, `checksums_verify_now`, `checksums_enforced` | the record is append-only and complete, a machine and a human witness can check it, and the asset fingerprints verify and are checked |

One rule in three parts — the record, the witness, the guarantee — with the worst part deciding the verdict. [Full text](RULES-LEDGER.md).

Every number comes with **one command** that does the right thing. Not general advice, a command.

There are only three verdicts: **verified** / **broken** / **not measurable** (with the reason). The third verdict is part of the design, not a failure.

## What it does not measure, plainly

- **The quality of tests.** The tool sees that a test exists and calls the code, not that it catches a fault.
- **Branch protection and two-factor state** without `--online`. There is no way to read them from a local repository.
- **The two-factor state of someone else's account.** GitHub does not publish it; if more than one account can push, the tool says "not measurable" until the organisation enforces it.
- **Secrets that are not in the repository:** CI variables, host settings, the machine.
- **Files on disk rather than in the index.** Generated folders are excluded.
- **Secrets inside archives and media.** The scan reads text, not the files inside a zip.
- **Projects that are not Python** are measured by naming as far as it goes.
- **Speed.** This is not a lint tool that runs on every save.

## The sample

`sample/` holds a real run against two small public repositories, pinned to a commit so the numbers stay fixed. The commands and the output are inside:

```bash
make sample
```

The two repositories are not ours and their code is not stored here: it is cloned at run time and removed afterwards.

## Repository layout

```
RULES.md / RULES.ar.md               the ten code rules
RULES-ACCOUNT.md / .ar.md           the account rules
RULES-SECRETS.md / .ar.md           the secrets rules
RULES-LEDGER.md / .ar.md            the record-and-witness rule
measure.py                          the one tool, a report per family
tests/test_measure.py               the tool's tests
sample/                             a real sample + its output
.github/                            CODEOWNERS + the CI step that runs the tests
run.sh                              tests + measurement + sample, one command
```

## Measuring this repository against itself

This repository is measured by the same tool, against the same standard, with no exception. The result at release (without `--online`):

| Family | Verified | Broken | Not measurable |
|---|---|---|---|
| Code | 5 | 1 | 4 |
| Account | 0 | 0 | 2 |
| Secrets | 1 | 0 | 2 |
| Record and witness | 1 | 0 | 0 |
| **Total** | **7** | **1** | **8** |

What is broken is written here instead of hidden, and only one rule is left: every commit is unsigned, because there is no signing key on the machine that wrote it, and fixing that means rewriting the history, which is the repository owner's call.

The mirror rule reads "not measurable", not broken: a clone sees one host, so a second host is passed at run time with `--mirrors=<host>` and nothing about it is written into the repository. Both workflows now pin `actions/checkout` and `actions/setup-python` by full commit SHA and declare `permissions: contents: read`, which is what moved supply chain and the ASVS pack from broken to verified.

## License

Two licenses, by file type. The code (`measure.py`, `run.sh`, `tests/`, `.github/workflows/`) is **Apache-2.0**, full text in `LICENSE`. The rules and their text (`README*.md`, `RULES*.md`, `AGENT.md`, `CHANGELOG.md`, `sample/`, `v1.1/`, `lab/`) are **CC BY 4.0**, full text in `LICENSE-CC-BY-4.0`: use, change and redistribute them with credit to Abdelrahman Rabaa.

## Notes on the two-factor rules

The account rules are not published with the account's state filled in on purpose. Publishing the two-factor state of a named account in a public repository is a map for an attacker. The measurement runs locally with `--online`, and the result is told to the repository owner, not to the world.
