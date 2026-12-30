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

# GitHub Actions review

Reads every workflow in a GitHub organization, finds the ones that publish packages, and reports supply-chain risks in them.

One agent uses a model, to tell release workflows from tests and documentation. The security checks are pattern matching.

## Set it up

1. **Import this folder** ([how](../README.md#install-a-pipeline)).
2. **Check the model** on `gha_publishing`: `GHA_PROVIDER` and `GHA_MODEL`, set in `agents/env/gha_publishing.env`.

## Run it

Run `gha_orchestrator`.

| Input | Required | What to give |
|---|---|---|
| `github_owner` | Yes | The organization, such as `apache` |
| `read_pat` | Yes | A token that can read its repositories |
| `write_repo` | Yes | Where the reports go. **Use a private repository** |
| `write_directory` | Yes | A folder in it |
| `write_pat` | Yes | A token that can push to it |
| `fresh` | No | `true` clears the cache and starts again |

An organization with thousands of repositories takes a long first run. Later runs reuse what hasn't changed.

## Read the result

| File | What it is |
|---|---|
| `brief.md` | One page: what to do first. Start here |
| `review.md` | Publishing and security findings together |
| `security.md`, `pmcs/` | Findings by check and by project, with what was fixed since the last run |
| `publishing.md`, `publishing_detail.md`, `channels/` | Which repositories publish what, and where |
| `publishing_risks.md` | Dangerous patterns in publishing workflows |
| `artifact_verification.md` | Whether the packages are really on the registries |
| `action_health.md`, `bernies.md` | Dependencies that rest on one or two maintainers |
| `json_export.json` | The same data for other tools |

## What it checks

| Check | Severity |
|---|---|
| `pull_request_target` that checks out the pull request's code | Info to Critical |
| `${{ }}` in `run` blocks, where a value could run as code | Low to Critical |
| `GITHUB_TOKEN` with more access than it needs | Low to High |
| Self-hosted runners that pull requests can reach | Info to High |
| Third-party actions pinned to a tag, not a commit | Medium |
| The same problems inside composite actions | Low to Medium |
| No Dependabot or Renovate configuration | Low |
| `actions/cache` used on pull requests | Info |

How severity is decided, what each agent stores and how caching works are in [agents/README.md](agents/README.md).

## Tests

```
cd gha-review/agents && python3 tests/test_security_checks.py
```
