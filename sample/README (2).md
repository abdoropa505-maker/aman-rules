عبدالرحمن رباع — [github.com/abdoropa505-maker](https://github.com/abdoropa505-maker)

# The sample

A real run of the tool against two public repositories, **pinned to a commit** so the numbers stay the same however those repositories change afterwards.

| Sample | Commit | Result |
|---|---|---|
| `octocat/Hello-World` | `7fd1a60` | verified 2 · broken 3 · not measurable 11 |
| `psf/requests` | `76dfda3` | verified 1 · broken 7 · not measurable 8 |

Full output: `report-hello-world.txt` / `.json` and `report-requests.txt` / `.json`.

## Re-run it

```bash
./sample/run.sh
```

It clones both repositories into `sample/work/`, runs the tool, writes the output, and deletes the clones. Their code is not stored here.

## What the sample shows

**`Hello-World`** is almost an empty repository: a README, three commits, one tag. The tool reports "not measurable" on eleven rules because there is nothing to measure yet, which is the difference between "not applied" and "not measurable".

**`requests`** is a real, large project: test files, more than a hundred tags, CI that runs the tests through `make ci`. The tool verifies rule 3 there, and breaks rule 4 because the project is a library distributed to others and does not pin its own dependencies, which is correct for a library.

**The account rules are not measurable in the sample**: reading them needs `--online` with the owner's `GITHUB_TOKEN`, and putting your own token on someone else's repository is not right.

**`requests` breaks a secrets rule** because it carries test TLS certificates in `tests/certs/`: real certificates, not service secrets. The tool counts them and reports `secrets_in_test_paths`, so it states the number in full and leaves the decision to a person. That is the difference between a number and a decision.
