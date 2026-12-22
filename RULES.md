عبدالرحمن رباع — [github.com/abdoropa505-maker](https://github.com/abdoropa505-maker)

# Code rules — ten

Version 1.0, December 2026. [العربية](RULES.ar.md)

Ten properties a code repository needs so that work is not lost and not silently changed. Each rule below gives the property, the failure it prevents, the numbers that measure it, the limit of that measurement, and the case where it does not apply.

Rule numbers are stable identifiers: they are the ids in the tool's JSON, and 7 is reserved so that no number ever changes meaning between releases.

## Scope

These ten rules cover **integrity** (the work stays what it was) and **availability** (a copy stays obtainable). They do not cover **confidentiality**: nothing here hides content, encrypts it or manages keys; encryption has to come from somewhere else. They also do not cover performance, ease of change, or whether the code is any good. A repository that satisfies all ten can still be bad software.

They come from the failure modes that lose or corrupt a repository: one copy, unknown author, untested code, versions that drift between installs, binaries that change invisibly, and releases nobody authorised. Each rule names one of those and one measurement that shows it.

---

## 1. Independent redundancy from day one

**Rule.** The repository has copies on at least two independent hosts from the first commit, not after an outage.

**Why.** One host is one point of failure: a locked account, a billing lapse or a deletion ends the work. Independence means a different host (GitHub and GitLab, for example), not a second remote on the same host, because a blocked account takes both with it.

**How it is measured.** `remotes`, `remote_hosts`, and `declared_mirrors`, the last taken from the `--mirrors=<host>` option passed at run time. Verified when the distinct hosts across remotes and declared mirrors is 2 or more. With no mirror passed and one host visible, the verdict is **not measurable**, not broken: the tool does not claim there is no mirror.

**Limit.** The count is of configured hosts and the mirrors named at run time. A named mirror is an input to the measurement, not a fact the tool checked: it does not prove the mirror is current, or that you can still sign in to it.

**When it does not apply.** A throwaway project a few hours old, or a repository that must not leave one host. Then the honest verdict is "not applied", not a second remote added to make the number green.

---

## 2. Every commit signed and attributed

**Rule.** Every commit carries a signature and a known author email, and no commit has an unknown origin.

**Why.** The signature is what shows that the person named wrote it, rather than a line in a config file. Without it, history is a claim, not evidence.

**How it is measured.** `commits`, `commits_signed`, `signed_ratio`, `authors`, `unattributed_commits`. Verified when `signed_ratio = 100%` and `unattributed_commits = 0`, with `authors` a known list.

**Limit.** A signature proves who wrote a commit, not that the commit is right. That judgement is review (rule 6) and tests (rule 3), which is why this rule is measured on two numbers and not one.

**When it does not apply.** Commits from a bot (dependabot, for example): the bot needs its own known identity and key, not to be removed from the account.

---

## 3. Verified by execution

**Rule.** Tests run the real code and fail when it breaks, and CI runs the tests automatically.

**Why.** A test that hands a function its own expected value is documentation in another shape. A test nobody runs is a copy nobody read.

**How it is measured.** `test_files`, `test_lines`, `source_lines`, `ci_runs_tests`, `tests_import_repo_code`. Verified when `test_files > 0`, `tests_import_repo_code = 1` and `ci_runs_tests = 1`.

**Limit.** The tool measures that a test exists and imports the code, not that it catches a fault. The real proof is breaking the code on purpose and watching the test go red; for that reason this is the weakest verdict of the ten.

**When it does not apply.** A one-off script, or a documentation repository with no code. Then the rule is not applied, and the correct verdict is "not measurable", not "broken".

---

## 4. One canonical pinned version

**Rule.** Dependencies are pinned exactly (`==`, not `>=`), a lockfile closes the whole tree, and a tag marks the version that was released.

**Why.** A range means every install can produce a different tree, which is exactly what "one version" forbids.

**How it is measured.** `lockfiles`, `dependencies`, `exact_pins`, `exact_ratio`, `tags`, `latest_tag`. Verified when `exact_ratio = 100%`, `lockfiles ≥ 1` and `tags ≥ 1`.

**Limit.** A tag says "this is the released version"; it does not say anyone reviewed it. Review is rule 6.

**When it does not apply.** A library you distribute: pinning its dependencies harms the people who install it, because it blocks their security updates. So this rule is measured on the application that ships, not on the library that is shipped. The sample shows it exactly: `psf/requests` reads broken here, which is correct behaviour for a library. The same goes for a repository with no dependencies and no releases: there is no canonical version to measure.

---

## 5. Fingerprinted artifacts

**Rule.** Files that are not text (images, models, APKs, archives) are not committed without a fingerprint.

**Why.** A binary committed to git changes and nobody sees it: the diff says nothing about it. A checksum file makes any change visible and refusable.

**How it is measured.** `binaries`, `binaries_without_hash`, `checksum_files`. Verified when `binaries_without_hash = 0`. With binaries present and `checksum_files = 0`, the rule is broken.

**Limit.** A fingerprint protects against the wrong change, not against deletion. Deletion is covered by rule 1.

**When it does not apply.** A repository with no binaries: the rule is required in principle and needs no action, and the verdict is "verified" with that reason stated.

---

## 6. Release authorization

**Rule.** Nobody publishes without a documented authorization path: `CODEOWNERS` names the owner of each file, branch protection blocks direct pushes, and release tags are signed.

**Why.** Publishing is the moment work becomes public and irreversible. An owner list, a protected branch and a signed tag make that moment traceable to a person who allowed it.

**How it is measured.** `codeowners`, `branch_protection`, `signed_tags`, `tags`, `release_workflow`. Verified when `codeowners = 1`, `branch_protection = 1` and `signed_tags = tags`.

**Limit.** Branch protection **cannot** be read from a local clone. The tool reports it "not measurable" until you run with `--online` (which reads it from GitHub) or run the check command yourself. Any tool that tells you branch protection is on without asking the host is lying.

**When it does not apply.** A personal repository with one committer, where CODEOWNERS means little. Branch protection and signed tags still have their point there: they protect you from yourself when you are in a hurry.

---

## 8. Supply-chain score

**Rule.** Every action a workflow uses is pinned to a full commit SHA, and the project's supply-chain posture scores above the threshold on an external check.

**Why.** A workflow that runs `uses: owner/action@v4` runs whatever that tag points at today, under your repository's token. A SHA cannot move.

**How it is measured.** `workflows`, `unpinned_actions`, `scorecard_score`, `scorecard_pinned_dependencies`, `scorecard_branch_protection`. Verified when no `uses:` is unpinned and the score is at least 7/10 with the two sub-checks at 10/10. The scores are read with `--online`; without it the verdict is "not measurable" with the command to run.

**Limit.** The score is someone else's opinion of your posture, computed from outside; it cannot see what runs on your machine.

**When it does not apply.** A repository with no workflows: nothing runs, nothing to pin, and the verdict is "not measurable" with that reason.

---

## 9. Input, authorization and logging checks

**Rule.** Code is checked against a fixed, published list of injection, missing-authorization and secret-logging patterns, and every workflow declares least-privilege `permissions:`.

**Why.** These patterns account for most of the exploitable defects in ordinary projects, and each one is cheap to find mechanically before release.

**How it is measured.** `injection_sinks`, `workflows_without_permissions`, `secret_logging_hits`, `cwe_patterns_checked`, `cwe_allowlisted`, `source_files_scanned`. Verified when there is no unexcused sink, no secret written to a log, and every workflow declares `permissions:`.

**Limit.** A pattern list finds patterns. It cannot prove the absence of a vulnerability, and it is not a penetration test. Every excuse lives in one file, `.cwe-allow`, with a reason per line, so an exemption is visible rather than silent.

**When it does not apply.** A repository with no code in a scanned language: "not measurable", with the language list stated.

---

## 10. Agent actions declared and gated

**Rule.** An agent that works in the repository has a written list of what it may do, and every high-impact action in the code is either declared in that list or requires approval.

**Why.** An agent with a shell and a token can delete, deploy or pay. The declaration is what turns "it should be careful" into a checkable list with a gate on each dangerous line.

**How it is measured.** `agent_actions_declared`, `high_impact_actions`, `high_impact_without_approval`, `high_impact_without_log`, `ungated_high_impact`, from `AGENT.md`. Verified when every high-impact action is declared with an approval and a log.

**Limit.** It reads declarations and code, not runtime behaviour. An agent can still do something none of the patterns catch.

**When it does not apply.** No agent and no high-impact action: there is no agent surface to measure, and the verdict says so.

---

## 11. An untested backup is not a backup

**Rule.** A restore is performed on a schedule, logged with the date, the tag, the result, the source and the tree hash, and the source is a different host from the one being backed up.

**Why.** A backup that has never been restored is a file with good intentions. The restore is the only measurement of a backup; everything else is faith in a copy.

**How it is measured.** `restore_log_entries`, `last_restore_age_days`, `last_restore_result`, `offsite_restore`, from `RESTORE.log`. Verified when the last restore passed, is recent, and came from another host.

**Limit.** The log is a written record, and the tool reads it; it does not perform the restore itself. `--restore-test` does perform one and appends the line.

**When it does not apply.** Before the first restore: "not measurable", and no empty log is created to make it green. The log starts with the first real restore.

---

## How the rules fit together

- Rule 1 protects against loss. Without it, every other rule is protected in one place.
- Rule 2 and rule 6 are two halves of one question: 2 shows who wrote, 6 shows who allowed it to go out.
- Rule 3 is what detects that the content changed, and rule 4 is what says what it changed from.
- Rule 5 protects the only thing with no diff.
- Rules 8, 9 and 10 protect the paths that run code you did not write, on input you did not check, with permissions you did not intend.
- Rule 11 is the only rule that tests the other ten's assumption: that a copy still exists and can be brought back.

No rule stands alone. A repository that applies five of ten leaves a door open, and the tool shows you that door by name.
