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

# GHA Review Agents

Agents that scan a GitHub organization's Actions workflows to identify which repos publish packages to registries, verify what's actually published, and flag security risks in those pipelines.

## Project Structure

```
├── gha_orchestrator.py        Runs full pipeline, pushes reports to GitHub
├── gha_prefetch.py            Caches workflow YAML + composite actions from GitHub
├── gha_publishing.py          LLM-classifies workflows (release, snapshot, CI, docs)
├── gha_security.py            Pattern-matching security checks, per-PMC reports
├── gha_publishing_detail.py   Enriched YAML parsing + GitHub API run history
├── gha_artifact_verify.py     Registry API queries for artifact verification
├── gha_action_health.py       GitHub Actions dependency bus factor
├── gha_bernies.py             Project dependency bus factor analysis
├── gha_review.py              Combined risk assessment report
├── gha_brief.py               One-page executive action plan
├── gha_json_export.py         Machine-readable structured export
└── tests/
```

## Architecture

The agents share data through data-store namespaces. Only `gha_publishing` uses the LLM. All others are pure computation.

```
gha_prefetch ────▸  ci-workflows:{owner}
gha_publishing ──▸  ci-classification:{owner}, ci-report:{owner}
gha_security ────▸  ci-security:{owner}, ci-security-history:{owner}
gha_publishing_detail ──▸  ci-publishing-detail:{owner}
gha_artifact_verify ────▸  ci-artifact-verify:{owner}
gha_action_health ──────▸  ci-action-health:{owner}
gha_bernies ────────▸  ci-bernies:{owner}
gha_review/brief/json_export ──▸  ci-combined:{owner}
```

Dependency order: prefetch → publishing + security → publishing_detail → artifact_verify + bernies → review + brief + json_export

## How to Run

### Orchestrator

```
gha_orchestrator    github_owner: apache
                    read_pat: ghp_...
                    write_repo: your-org/private-reports
                    write_directory: gha-review/reports
                    write_pat: ghp_...
```

Output:

```
{write_directory}/
├── README.md
├── brief.md, review.md, publishing.md, security.md
├── publishing_detail.md, publishing_risks.md, artifact_verification.md
├── bernies.md
├── action_health.md
├── json_export.json
├── channels/
│   ├── README.md
│   └── pypi.md, npm.md, maven_central.md, docker_hub.md, ...
└── pmcs/
    ├── README.md
    └── airflow.md, beam.md, casbin.md, flink.md, ...
```

### Inputs

| Agent | Required | Optional |
|-------|----------|----------|
| gha_orchestrator | `github_owner`, `read_pat`, `write_repo`, `write_directory`, `write_pat` | `fresh` |
| gha_prefetch | `github_owner`, `read_pat` | `rescan` |
| gha_publishing | `github_owner` | `redacted_severity` |
| gha_security | `github_owner` | `redacted_severity` |
| gha_publishing_detail | `github_owner`, `read_pat` | `repos`, `channels` |
| gha_artifact_verify | `github_owner` | `repos`, `channels` |
| gha_action_health | `github_owner`, `read_pat` | — |
| gha_bernies | `github_owner`, `read_pat` | `repos` |
| gha_review, gha_brief, gha_json_export | `github_owner` | `redacted_severity` |

### Multi-File Output Routing

Three agents return JSON with multiple files. The orchestrator routes them:

| Filename pattern | Pushed to |
|-----------------|-----------|
| `channel-{name}.md` | `channels/{name}.md` |
| `pmc-{name}.md` | `pmcs/{name}.md` |
| `channels-index.md` | `channels/README.md` |
| `pmcs-index.md` | `pmcs/README.md` |
| anything else | top-level |

### LLM

| Agent | Provider | Model | Params |
|-------|----------|-------|--------|
| gha_publishing | `GHA_PROVIDER` | `GHA_MODEL` | `temperature=0, reasoning_effort=disable, max_tokens=2048` |
| All others | none | — | — |

## fresh

When `fresh: true`, the orchestrator clears 7 CouchDB namespaces before running. `ci-security-history` is NOT cleared so progress tracking survives. Default is `false`.

## Progress Tracking

The security agent tracks findings across runs via `ci-security-history:{owner}`. Each finding gets a stable hash. On each run, diffs current against previous: findings gone from the previous run are marked resolved. PMC pages show resolved history. Projects at zero findings get an all-clear page. First run establishes the baseline.

## Everything goes inside run()

Governor calls `run()` without the file's other names:

- Module-level `import X` survives for framework imports only (`httpx`, `agent_factory`, `services.llm_service`)
- `from X import Y`, constants, functions, classes do NOT survive at module level
- All `def`, all stdlib imports go inside `run()`

## Security Checks

12 checks. `missing_codeowners` is scanned but excluded from reports.

| Check | Severity |
|-------|----------|
| `prt_checkout` | CRITICAL-INFO |
| `self_hosted_runner` | HIGH-INFO |
| `run_block_injection` | LOW-CRITICAL |
| `unpinned_actions` | MEDIUM |
| `broad_permissions` | LOW-HIGH |
| `composite_action_input_injection` | MEDIUM |
| `composite_action_unpinned` | MEDIUM |
| `composite_action_injection` | LOW |
| `missing_codeowners` | LOW (excluded from reports) |
| `missing_dependency_updates` | LOW |
| `cache_poisoning` | INFO |
| `third_party_actions` | INFO |

## Push Utility

The orchestrator pushes every report in one commit, through GitHub's Git Data API.

## CouchDB Namespaces

| Namespace | Writer | Readers |
|-----------|--------|---------|
| `ci-workflows:{owner}` | gha_prefetch | gha_publishing, gha_security, gha_publishing_detail, gha_artifact_verify |
| `ci-classification:{owner}` | gha_publishing | gha_publishing_detail, gha_json_export |
| `ci-report:{owner}` | gha_publishing | gha_review, gha_brief, gha_json_export |
| `ci-security:{owner}` | gha_security | gha_review, gha_brief, gha_json_export |
| `ci-security-history:{owner}` | gha_security | gha_security |
| `ci-publishing-detail:{owner}` | gha_publishing_detail | gha_artifact_verify |
| `ci-artifact-verify:{owner}` | gha_artifact_verify | — |
| `ci-action-health:{owner}` | gha_action_health | — |
| `ci-bernies:{owner}` | gha_bernies | — |
| `ci-combined:{owner}` | gha_review, gha_brief, gha_json_export | — |

## Test Suite

```bash
python3 tests/test_security_checks.py
```

19 tests. Run before deploying security agent changes.