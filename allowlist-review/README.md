<!--
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
-->

# Allow-list review pipeline

Keeps the GitHub Actions allow list in
[apache/infrastructure-actions](https://github.com/apache/infrastructure-actions)
reviewed without depending on one volunteer to do it. On a schedule, it does
what a maintainer does today by asking an agent to "sweep all PRs":

- sorts the open pull requests and reviews the ones that change the allow list
- proposes approvals for the ones where everything checks out
- says exactly what is wrong with the rest
- drafts issues for upstream actions that should verify what they download or
  attest the binaries they ship
- finds allowed actions that use another action that isn't allowed, or that
  expires first
- plans how to replace the wildcard (`'*'`) entries with specific versions

It runs on Governor, laid out like the ASVS pipeline. `allowlist_orchestrate`
is the only entry point.

**It never approves, merges, comments or opens an issue.** It writes a report to a
private repository and mails a digest. A person acts on them.

## Flow

```
allowlist_orchestrate
  1  checks tokens, output repository and env; reads the review rules
  2  allowlist_fetch_queue       open PRs, sorted into buckets       no model
  3  allowlist_analyze_pr   ×N   one PR that changes the allow list  HEAVY
       allowlist_draft_upstream  issue + comment, when a check       MEDIUM
                                 failed for a real reason
  4  allowlist_check_nested      the whole list, against itself      no model
  5  allowlist_plan_wildcards    the next batch of '*' entries       no model
  6  allowlist_render_report     report, approval batch, digest      no model
  7  allowlist_push_github       to outputRepo                       no model
  8  allowlist_send_mail         the digest, when there is news      no model
```

The review rules are not in this pipeline. The case table and precedents are
read at the start of each run from that repository's `analyze-action-pr` skill,
on its default branch. Add a precedent there and the next run uses it.

## Quick start

1. Import this folder ([how](../README.md#install-a-pipeline)).
2. Set `agents/env/allowlist_orchestrate.env` as `env_vars` on
   `allowlist_orchestrate`. The others inherit it. A missing tier variable stops
   the run with the full list.
3. Run it:

```
sourceToken:     read-only token; must be able to read Actions logs
outputRepo:      a PRIVATE repository
outputToken:     token that can push to outputRepo
outputDirectory: allowlist-review      (default)
mode:            all                   (default; or sweep, wildcards)
prNumbers:       1669,1670             (optional)
force:           true                  (optional: ignore cached reviews)
mailTo:          private@infra.apache.org    (optional: empty sends no mail)
mailFrom:        the sending account's apache.org address
smtpUser:        the account for the relay
smtpPassword:    its password
```

To offer it as a Governor workload, publish one in Governor's workload editor
with deployment `allowlist_orchestrate`. Nothing about the workload is kept in
this repository, so no token or password is ever committed.

| Field | Value |
|---|---|
| Inputs people choose | `mode`: choice of `all`, `sweep`, `wildcards`; `prNumbers`: optional text |
| Fixed inputs | `sourceToken`, `outputRepo`, `outputToken`, and for mail `mailTo`, `mailFrom`, `smtpUser`, `smtpPassword` |
| Optional fixed inputs | `sourceRepo` (default `apache/infrastructure-actions`), `outputDirectory` |

Governor shows fixed inputs to nobody who runs the workload and replaces them
with a placeholder in run records. Running `allowlist_orchestrate` directly
instead keeps its inputs, tokens included, on the run page, so test through a
workload limited to your own project, for example with `mailTo` set to
`your project's private list`.

`sourceRepo` defaults to `apache/infrastructure-actions`. Every few days is
enough: a PR whose commit and checks haven't changed isn't read again for a
week.

| Output | |
|---|---|
| `outputText` | short run summary |
| `email_subject`, `email_body` | the digest |
| `has_news` | false when nothing changed since the last run |
| `mailed` | what happened to the mail |
| `drafts`, `security_review`, `warnings` | the approval notes, issues and comments, in the shape Governor's Drafts card shows (the same patch as `magpie_skill`; without it they are only in the report) |
| `run_health` | `{broken, degraded, reasons}` |

## Mail

A mail goes out when there is news since the last run, or when the run failed. A
quiet run sends nothing, and neither does one limited by `prNumbers`. If the
mail fails, the run is marked degraded and the next one reports the same news
again.

It goes through `mail-relay.apache.org` on port 587 (`ALLOWLIST_SMTP_HOST`
changes that) with the account's LDAP login. Use a role account, not a person's
password. `mailFrom` has to be that account's address, and a private list may
hold its mail for moderation until the address is allowed to post.

The digest can name a suspected problem before upstream knows. So recipients
must be `apache.org` addresses, and the usual public lists (`dev@`, `users@`,
`commits@` and so on) are refused. It can't recognise every public list.

To test the settings alone, run with `mode: mailtest` and the four mail inputs.
It sends one line and reviews nothing.

## What lands in outputRepo

`{outputDirectory}/{date}-{time}/`:

| File | |
|---|---|
| `report.md` | the whole queue, what to act on first |
| `approve.graphql` | approves the proposed PRs in one request, once a person puts their handle in |
| `merge-ready-N.graphql`, `merge-after-approving-N.graphql` | merges, three to a file |
| `drafts.md` | issues and comments to edit and post |
| `wildcards.md` | the plan for the `'*'` entries |
| `metadata.yml` | commit, models, skill version |

The GraphQL files name the commit that was reviewed, so GitHub refuses them if
the PR was pushed to since. Three merges to a file, and the warning about 502s,
come from the `sweep-open-prs` skill.

## When an approval is proposed

The model reads code written by strangers, and some of it may be written for
the model. So **the model can hold a PR back, but can't wave one through.** Code
decides, and proposes an approval only if all of this is true:

- `verify` passed, and its log shows it looked at every version the PR adds
- the PR changes version lines and nothing else
- the tag points at the pinned commit
- there is an approved version to compare with, and the action isn't new
- the added lines have no pipe to shell, new download, `eval`, decode-and-run,
  runtime token or hidden character
- no entry point, nested action or base-image publisher changed in a way that
  needs a look, and every nested action is on the allow list
- compiled files didn't change on their own
- every changed source file was read, with no high concern
- the model, given the skill's cases and precedents, would approve too

Anything else goes under "Needs a person", with the reason. A failed model call
counts as "not read". The list of changed files comes from comparing the two
commits' trees, because GitHub's compare view starts at the merge base and is
wrong for actions released from detached commits.

PRs already approved go through the same gate before they are listed as ready to
merge. Ordinary code changes are listed but not reviewed.

## Upstream drafts

For cases A, B, C and F, a draft asks upstream to verify a download or attest
its binaries. For case E, it goes to the allow-list repository, because the
verifier is what's wrong. Code supplies the quoted lines, the links and what
upstream already publishes; the model writes the title, the reason and the
suggested fix. It searches for an existing issue first, and each draft is
written once and reused until an issue exists.

When the source reading raised a high concern, nothing is drafted. The report
says to check it before saying anything in public.

It drafts issues, not upstream pull requests.

## Allowed actions that stop working

An allowed action often uses others, and each has to be allowed at that exact
commit. On 2026-12-14 `carabiner-dev/actions/ampel/verify` v1.2.9 expired while
`sbt/setup-sbt` v1.5.11 to v1.6.1 still used it, with about 26 repositories
behind them. A sweep of PRs sees that only if one happens to be open.

`allowlist_check_nested` follows `uses:` through every level for each version
on the list. It reports a nested version that is missing, or that expires
before the one that needs it, with the projects affected. Missing, or due
within 30 days, goes in the mail; the rest is in the report.

It reads the list in the repository, not the organisation's live setting. Infra
copies one to the other, and a lag hides a break until the copy runs. The
repository's hourly `check-for-transitive-failures` run tests the live setting,
for the newest version of each action, so the report also says when that is
failing.

## Wildcard entries

While `'*'` is listed, `uses: owner/action@v5` runs. Once only commits are
listed, that line fails to start unless the project locks it in `actions.lock`.
So each entry gets one of four answers:

| Answer | Meaning |
|---|---|
| remove | no Apache project uses it |
| ready | every use is pinned to a commit: the entry to paste is in the plan |
| projects first | some projects use a tag: the plan lists each workflow and the line it should have |
| something in the way | archived, no release, or the search was incomplete |

GitHub allows 10 code searches a minute, so each run plans
`ALLOWLIST_WILDCARD_BATCH` entries, oldest plan first. The search sees default
branches only.

## Optional settings

| Variable | Default | |
|---|---|---|
| `ALLOWLIST_PR_CONCURRENCY` | 2 | PRs reviewed at once |
| `ALLOWLIST_READ_CHUNK_CHARS` | 40000 | source per HEAVY call |
| `ALLOWLIST_READ_MAX_CHUNKS` | 8 | beyond this the PR is held as too large |
| `ALLOWLIST_WILDCARD_BATCH` | 10 | |
| `ALLOWLIST_SKILL_PATH` | `.agents/skills/analyze-action-pr/SKILL.md` | |
| `ALLOWLIST_SMTP_HOST` | `mail-relay.apache.org:587` | port 465 uses TLS from the start |
| `ALLOWLIST_PUBLIC_OUTPUT` | unset | `true` allows a public `outputRepo` |
| `ALLOWLIST_HEAVY_STREAM`, `ALLOWLIST_MEDIUM_STREAM` | unset | as in ASVS |

## Limits

- It doesn't rebuild actions. That needs Docker and stays in the repository's
  `verify` job; this reads the result.
- A download it doesn't recognise as one is left to `verify` and the model.
- Documentation, tests and the upstream repository's own CI files are not read,
  unless `action.yml` names them.

## Tests

```
pip install httpx
for t in tests/test_*.py; do python3 $t || echo "FAILED $t"; done
```

They need git but no network, gofannon or model: GitHub is faked over real git
repositories, and agents run as gofannon runs them, with only `run()` compiled.

Conventions are the ASVS pipeline's: everything inside `run()`, config in env,
no silent failures. `tests/test_shared_blocks.py` keeps the copied helpers
identical and checks that only `allowlist_push_github` can write to GitHub.
