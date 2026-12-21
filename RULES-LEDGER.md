عبدالرحمن رباع — [github.com/abdoropa505-maker](https://github.com/abdoropa505-maker)

# The written record and the witness — one rule

Version 1.0, December 2026. [العربية](RULES-LEDGER.ar.md)

Rule 7, key `ledger`. One rule in three parts, measured by the same tool as the other families.

## Scope

This rule covers two things only:

- **Integrity:** what happened can be found written down, and cannot be changed quietly.
- **Availability:** someone other than the author can see it and check it without asking the author.

It does not cover confidentiality (nothing here hides or encrypts anything), and it does not cover who is allowed to write; that is rule 6 in the code family. It also says nothing about the quality of what was written.

## The three parts

**1. The record.** Every operation has an entry, small or large, and the entry is append-only: you add a new line, you do not edit the one before it. "Written" here means something that works as a record: a line that says what changed, not the word "update".

**2. The witness.** A second party, not the one who wrote, who can see what happened and check it. In a code repository that is two things: a machine witness that runs somewhere else on every change (CI), and a dated human review.

**Not every witness is a witness.** Two cases are different and both matter. A witness who was harmed or put under pressure for testifying is no longer a trustworthy witness, and the record needs a second independent witness for the same fact. A witness who is themselves the subject of the operation is not a witness at all: they are a party, and their testimony is void from the start, however well written and however dated.

**3. The guarantee.** When the witness is not available, there is a stored guarantee that settles the dispute: a fingerprint (hash) of the assets that have no diff, and someone or something that checks that fingerprint, rather than only storing it.

## How it is checked

Every number below comes from one command: `python3 measure.py <path>`.

| Part | Numbers | Condition |
|---|---|---|
| The record | `recorded_entries` · `unrecorded_changes` · `chain_append_only` · `message_quality_ratio` · `register_coverage` | `unrecorded_changes = 0` · `chain_append_only = 1` · `message_quality_ratio ≥ 80%` · `register_coverage ≥ 90%` when an index file exists |
| The witness | `ci_configs` · `machine_witness` · `verifier_entry_point` · `human_witness` | `machine_witness = 1` · `verifier_entry_point = 1` · `human_witness = 1` |
| The guarantee | `binaries` · `binaries_without_hash` · `checksum_files` · `checksums_verify_now` · `checksums_enforced` | `binaries_without_hash = 0` · `checksums_verify_now = 1` · `checksums_enforced = 1` |

The verdict for the rule: **broken** if any part is broken · **not measurable** if nothing is broken and some part cannot be read · **verified** if all three pass. The reason always names which part failed.

## The limits, stated

- **The append-only record.** git is itself an append-only record: every commit points at the one before it, so a rewritten history shows. The tool measures the chain (one root, not a shallow clone); it does **not** measure whether someone force-pushed at the host. That needs a read from the host.
- **The human witness.** The tool reads what is **inside the repository**. A pull-request review on GitHub is real and exists, but it is not readable from the repository, so the verdict comes back "not measurable", not "broken". Anyone who claims a review is confirmed without asking the host is guessing.
- **A witness who was harmed, or who is the subject.** Neither is readable from inside a repository. The tool cannot see pressure on a witness, and cannot tell a witness from a party, so the verdict in both cases is "not measurable" and never "verified".
- **The guarantee by fingerprint.** It proves a file did not change. It does not prove the file is correct, and does not prove it exists anywhere else; that is rule 1 (redundancy).
- **Message quality.** `message_quality_ratio` measures length and distance from empty words, not whether the message describes the change. It is the closest estimate in this rule, and its limits are written here so they can be counted.

## When it does not apply

- **A project in its first hour:** the record is being built now, and the guarantee has nothing to hold yet. The honest verdict is "not applied yet", not an empty fingerprint file added to make the number green.
- **A project with no binary assets:** the guarantee part is not required, and it is verified with that reason stated (the same shape as rule 5 in the code family).
- **A library distributed to others:** asset fingerprints belong in the published release, not in the repository tree. The rule is measured on the repository that controls the release, not the one that receives it.
- **Solo work before any collaboration:** a human witness does not exist by nature. The rule says so by name; it does not invent a review.

## How it is measured on something that is not code

The tool does not assume the target is code. On a folder of documents it measures:

- **The record:** an index file (`INDEX.md` or `register.csv`) listing every file by name, and `register_coverage` measures how much of the folder it covers.
- **The guarantee:** a checksum file (`SHA256SUMS`) that is actually verified now, not only stored.
- **The witness:** a dated review record (`REVIEW.md` or `approvals/`).

## How it sits with the other rules

- Rule 2 says **who wrote it**. This rule says **where it is written** and **who saw it**.
- Rule 6 says **who is allowed**. This rule says **what happened** after they were allowed.
- Rule 5 protects an asset from change by fingerprint. The third part here extends it: someone has to check the fingerprint, not just store it.
- Rule 3 is the machine witness itself. This rule adds: who witnesses, and what guarantees the record when the witness is not available.

Rule 7 is the number and `ledger` the key, from the first release, so the number means the same thing in every report.
