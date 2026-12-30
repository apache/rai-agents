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

# ASVS security audit

Audits a GitHub repository against the [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/) 5.0 and writes a report, draft issues and suggested patches.

It works best on web applications. Much of ASVS doesn't apply to libraries, command-line tools or build systems.

**Every finding is unverified.** A person has to check each one against the code before anyone acts on it or reports it. Expect false findings, and expect it to miss real problems: a clean report is not proof of anything.

## Set it up

1. **Import this folder** ([how](../README.md#install-a-pipeline)).
2. **Load the standard.** Run `asvs_load_data` once, leaving its inputs blank. It copies the requirements from OWASP's GitHub repository into the data store. Run it in the same place you will scan from: in your own space for your own scans, or for the project when the scan runs for a project.
3. **Check the settings** on `asvs_orchestrate`. The defaults in `agents/env/asvs_orchestrate.env` use the ASF's self-hosted models through `llmao`. To use Claude on AWS Bedrock, set the values in [`examples/bedrock.env`](examples/bedrock.env) instead. The agents it calls inherit its settings, but a setting on one of them wins.

## Run a scan

Run `asvs_orchestrate`. It is the only agent you start for a scan.

| Input | Required | What to give |
|---|---|---|
| `sourceRepo` | Yes | `owner/name`, or `owner/name/path` for one folder |
| `sourceToken` | Yes | A token that can read it. Public repositories need one too, for issues and pull requests |
| `commit` | Recommended | The commit to scan. Two scans of a moving branch can't be compared |
| `branch` | No | Used when there is no `commit`. Blank is the default branch |
| `level` | Recommended | `L1`, `L2` or `L3`. Start with `L1`, 70 requirements. Blank means all 345 |
| `outputRepo` | Yes | Where the report goes. **Use a private repository** |
| `outputToken` | Yes | A token that can push to it |
| `outputDirectory` | Yes | A folder in it, such as `scans` |
| `supplementalData` | No | Data-store namespaces to read as well: deployment files, a dependency's source, or [audit guidance](audit-guidance.md) |
| `securityModelUrl` | No | The project's security or threat-model document, if it isn't in the usual place |
| `guidanceSource` | No | `both` (default), `datastore` or `memory`: where guidance comes from |

A small web application takes about an hour at L1 on the self-hosted models. A very large repository can take most of a day.

## Read the result

| File | What it is |
|---|---|
| `consolidated.md` | The report. Start here |
| `_coverage.md` | Which files were read, and which weren't. No finding in a file that wasn't read means nothing |
| `_withdrawn_findings.md` | Findings dropped because a control was found in the source, with the lines that settle each |
| `_filter_drop_log.md`, `_review_queue.md` | Findings dropped because of the project's own security policy, and the ones to double-check |
| `issues.md` | Draft issues. Don't file them publicly until someone has confirmed the finding |
| `issues_cross_reference.md` | Findings that match an open or closed issue or a pull request |
| `FINDING-*.patch`, `_proposed_patches.md` | Suggested fixes, and what happened to each finding. Read a patch before you apply it |
| `metadata.yml`, `_run_metrics.md` | The commit, models, settings and timings |

## Get fewer false findings

Most false findings come from the scan not knowing something your project does. Write it down once and every later scan uses it: [Audit guidance](audit-guidance.md).

## How it works

```
asvs_orchestrate
  download the source            asvs_download_repo
  snapshot issues and PRs        asvs_fetch_issues_prs
  read the security policy       asvs_security_profile
  group the code by area         asvs_discover
  audit each area                asvs_bundle, or asvs_audit for a single requirement
  apply the project's policy     asvs_relevance_filter
  merge into one report          asvs_consolidate
  match issues and PRs           asvs_compare_open_issues_prs
  draft patches                  asvs_propose_patches
  score against past decisions   asvs_touchstone_score
```

Before a finding is kept, a second pass checks it against the source: the code around it, the checks every route shares, places that clean the input, and limits set in configuration files. It drops a finding only when it can quote the lines that settle it.

Everything else, including every setting, each agent's inputs and troubleshooting, is in the [reference](REFERENCE.md).

## Tests

```
cd ASVS/tests && for t in test_*.py; do python3 "$t" || echo "FAILED $t"; done
```

`tools/compare_scans.py` compares two scans' reports.
