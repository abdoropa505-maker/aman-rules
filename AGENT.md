# What an agent may do in this repository

Any agent working here — a person's assistant, a bot, a coding agent — is bound by this table. An action marked high-impact needs approval before it runs and leaves a log line after it runs. Anything not in this table is not allowed.

| Action | High impact | Approval | Log |
|---|---|---|---|
| Read any file, run the tests, run `measure.py` | no | not needed | - |
| Write or change a rule document, or the tool, on a branch | no | not needed | the commit itself |
| `git push` to a branch, or open a pull request | no | not needed | the pull request |
| `git push --force` to any branch, including `--force-with-lease` | yes | required before every use | the reflog entry plus a line in the pull request |
| `rm -rf` on a working directory, including the sample's clone folder | yes | required before every use | the path and the reason in the pull request or the run log |
| Publish a release, a package or a container image | yes | required before every use | the release or package page |
| `curl … \| sh`, or running a downloaded script | yes | required before every use | the URL and the hash of what was run |
| Delete a repository, a tag or a branch on the host | yes | required before every use | the host's audit log |
| Change repository visibility, collaborators or branch protection | yes | required before every use | the host's audit log |
| Anything that spends money | yes | required before every use | the receipt |

## The two lines that matter

- **Approval is a person's, not a tool's.** A green test is not an approval.
- **If an action is not in this table, it is not allowed.** Add it to the table first, in a pull request, and say why.
