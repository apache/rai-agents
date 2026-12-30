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

# Issue helper

Reads a repository's open issues and drafts a comment for each: what the issue asks, where that is in the code, and a suggested patch.

**Experimental.** For issue triage on an Apache project, use [magpie](../magpie/). It proposes replies for your PMC to approve. This agent comments on GitHub itself when dry run is off, with no approval step.

## Set it up

1. **Import this folder** ([how](../README.md#install-a-pipeline)).
2. **Check the models** in `agents/env/gh_helper.env`. It uses three: a strong one to analyze issues, a cheaper one to map the code, and a small one to sort files.

## Run it

Start with a dry run. It does everything except post.

| Input | Required | Default | What it does |
|---|---|---|---|
| `repo` | Yes | | `owner/name` |
| `github_token` | Yes | | Read access is enough for a dry run. Posting needs Issues: read and write |
| `dry_run` | No | **`true`** | `false` posts comments and labels, publicly, as the token's account |
| `assignee` | No | everyone | Only issues assigned to this person. `none` for unassigned |
| `branch` | No | the default | The branch to read code from |
| `label` | No | `gh-helper` | The label it puts on each issue it has looked at. `none` for no label |
| `skip_already_triaged` | No | `true` | `false` comments again on issues it has already done |
| `skip_when_pr_open` | No | `true` | Leaves out issues an open pull request says it fixes |
| `detect_related_issues` | No | `true` | Looks for duplicates |
| `force_redownload` | No | `false` | Fetches the code again even if it hasn't changed |

There is no limit on the number of issues, so on a busy repository use `assignee` first. Read every comment in the dry run's `results` before you run it with `dry_run` set to `false`.

## What a comment holds

The kind of issue and the model's confidence, a summary, the code it concerns with line numbers, a suggested patch, open questions, and related issues. It also says when an issue looks stale. It never closes one.

Line numbers come from finding the quoted code in the repository. A quote that isn't there is dropped.

## Limits

- It reads code and runs nothing, so a patch may not work or even apply.
- It reads issue text written by anyone. Someone can write an issue meant to steer its comment.
- Issues are done one at a time. Thirty take 10 to 15 minutes.
