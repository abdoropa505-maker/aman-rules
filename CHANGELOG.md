# Changes

## 1.0.0 — December 2026

- First release: fifteen rules in three families — code (10), account (2), secrets (3) — plus the record-and-witness rule as its own section.
- One measurement tool (`measure.py`), standard Python 3, no `pip install`. One report per family, one command per number.
- Three verdicts only: verified / broken / not measurable, with the reason.
- The tool measures this repository against itself, with no exception.
- Tests for the tool, and a real sample against two public repositories pinned to a commit.
- CI runs the tests on three Python versions, then measures the repository, then runs the sample.
- MIT license.

## Unreleased

- License split: the code is Apache-2.0 (`LICENSE`), the rules and their text are CC BY 4.0 (`LICENSE-CC-BY-4.0`).
- The record-and-witness rule reports its witness as numbers and no longer decides on it; the record and the guarantee carry that verdict.
- The workflow runs the v1.1 checks from the repository root, with read-only permissions and both actions pinned to their release commits.
