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

# ASVS security audit: reference

Every input, output, setting and agent, and what to do when something goes wrong. To set up and run a scan, start with the [README](README.md).

`asvs_orchestrate` is the only agent you start for a scan. The rest it calls.

---

## Pipeline flow

```
                       asvs_orchestrate  (single entry point)
                                 │
   Step 1    ─────────────────►  asvs_download_repo
             wipe derived namespaces, fetch tarball, filter,
             store under files:{owner}/{repo}[/path]
                                 │
             (best-effort, before discovery)
             ─────────────────►  asvs_fetch_issues_prs   × audited repo
                                 + one call per dependency repo derived
                                   from supplementalData
             snapshot pinned to issues_prs:{repo}@{sha}
                                 │
   Step 1.5  ─────────────────►  asvs_security_profile
             synthesize the project's security posture ONCE, early,
             into security_profile:{owner/repo}/profile.md
                                 │
   Step 2    ─────────────────►  asvs_discover
             classify architecture → passes, domain_groups,
             false_positive_guidance        (skipped for tiny repos, T12)
                                 │
   Step 3    ─────────────────►  asvs_audit    (1 section  per call)
             pass-parallel        asvs_bundle   (2-6 sections per call)
             + section bundling
             per-section reports → audit-reports:{output_dir}  (CouchDB)
                                 │
   Step 3.5  ─────────────────►  stale per-section report cleanup
             (only when there were successes AND no failures)
                                 │
   Step 3.7  ─────────────────►  asvs_relevance_filter
             triage findings against the security profile
             → audit-reports-filtered:{output_dir}
             → _security_profile.md, _filter_drop_log.md,
               _suggested_audit_guidance.md, _review_queue.md
                                 │
   Step 4    ─────────────────►  asvs_consolidate
             extract → merge → render
             → consolidated.md, issues.md, _cvss_annotations.md
                                 │
             ─────────────────►  asvs_compare_open_issues_prs
             findings × issue/PR snapshot
             → issues_cross_reference.md   (pushed by the orchestrator)
                                 │
             ─────────────────►  metadata.yml + _run_metrics.md
```

Step numbering above is the orchestrator's own (`Step 1`, `Step 1.5`, `Step 2`,
`Step 3`, `Step 3.5`, `Step 3.7`, `Step 4`). There is no Step 5: publication
happens inside `asvs_consolidate` and the orchestrator's trailing pushes.

Every step calls `_mark()`, which timestamps the step and — when
`ASVS_METRICS_ENDPOINTS` is set — samples the serving engine's counters. The
deltas become `_run_metrics.md`.

### What the orchestrator does *not* do

- **It makes no LLM calls.** It still loads the full tier config at startup, for
  two stated reasons: to fail fast with one complete error listing every missing
  variable rather than dying on config 40 minutes in, and to log the resolved
  tiers so a run is reproducible from its own output.
- **It does not redact.** Reports are published unredacted to a single
  destination (`outputRepo`/`outputToken`). See
  [Redaction and disclosure](#redaction-and-disclosure).

---

## Where reports go

```
{outputRepo}/{outputDirectory}/{segments-below-org}/{leaf}/
```

`leaf` is `{segments}-{YYYY-MM-DD}-{short_sha}`. The models used are in `metadata.yml`, not in the path. A scan of a sub-path adds its folders: `superset/superset` gives `superset/superset/superset-superset-...`.

---

## Reports

Pushed to GitHub, in `{outputRepo}/{output_directory}/`:

| File | Produced by | What it is |
|---|---|---|
| `consolidated.md` | `asvs_consolidate` | The report. Executive summary, findings, positive controls, ASVS compliance summary, cross-reference matrix, level coverage analysis. |
| `issues.md` | `asvs_consolidate` | Draft GitHub issues, one per actionable finding. Informational findings are excluded and the header says how many. |
| `_cvss_annotations.md` | `asvs_consolidate` | CVSS++ annotation layer. One record per finding. Deterministic — no model calls. |
| `issues_cross_reference.md` | `asvs_compare_open_issues_prs` (pushed by the orchestrator) | The findings that match an open or recently-closed issue or an open PR, one row per match. |
| `metadata.yml` | `asvs_orchestrate` | Run manifest: project, repo, sha, date, models actually used, ASVS level, threat-model URL, findings total, timings, supporting files present, `sanity_check: PENDING`. |
| `_run_metrics.md` | `asvs_orchestrate` | Per-step wall-clock, and per-tier prefix-cache hit rate / prompt tokens / generation tokens / preemptions when `ASVS_METRICS_ENDPOINTS` is set. |
| `_security_profile.md` | `asvs_security_profile` | The synthesized security posture, including its Sources section. |
| `_filter_drop_log.md` | `asvs_relevance_filter` | Every dropped finding with its reason. |
| `_suggested_audit_guidance.md` | `asvs_relevance_filter` | Recurring drop patterns, formatted as `AGENTS.md` additions. |
| `_review_queue.md` | `asvs_relevance_filter` | Medium- and low-confidence drops, for a human to check. |

### Per-section reports stay in the data store

Per-section reports go to `audit-reports:{output_directory}`, keyed
`{pass_name}/{section_id}.md`. They are never committed to GitHub: a commit per
section would put finding titles in the repository's commit mail.

### `_cvss_annotations.md`

Written beside `consolidated.md`. **No model calls, no added latency, and
`consolidated.md` is not modified.** Each finding gets:

```
ASVS:5.0.0/REQ:2.1.1,2.1.2/LVL:1/STATUS:absent
CVSS++:1.0/PRV:L/VFY:U/CNF:M/DEP:default/DEC:Track*/PIV:STATUS/ASOF:2026-10-29/TTL:P180D
```

| Field | Meaning |
|---|---|
| `PRV:L` | Provenance: language model. Always `L`. |
| `VFY:U` | Verification: unverified. Always `U`. |
| `CNF` | Confidence, **derived** — `H`/`M`/`L`. |
| `DEP` | Deployment assumed (`ASVS_SCORE_DEPLOYMENT`, default `default`). |
| `DEC` | SSVC-style outcome: `Track`, `Track*`, or `Attend`. |
| `PIV:STATUS` | The pivot field. |
| `ASOF` | Assessment date (UTC, ISO). |
| `TTL` | Revisit window (`ASVS_SCORE_TTL`, default `P180D`). |

**`CNF` is derived, never self-reported.** The model that wrote a finding is not
a witness to its own reliability — the relevance filter has emitted
`confidence: high` on a drop that was plainly wrong — so confidence comes from
facts about how the finding was produced, which the pipeline knows and the model
does not:

- `L` — the finding reports a file as not provided to the analysis (a scope
  artifact), or its section did not render cleanly (code-fence damage).
- `H` — corroborated across two or more section reports.
- `M` — a single section report, unverified. This is the default.

`DEC` follows from `CNF` and severity: nothing unverified reaches `Act`, and
nothing a model asserted alone reaches a maintainer's urgent queue.
`CNF:L` → `Track`; `CNF:M` → `Track*`; `CNF:H` → `Attend` if severity is High or
Critical, else `Track*`.

The record's `LVL:` and the summary table's `Level` column are `min()` of the
finding's ASVS levels — **the easiest level it breaks**, not the hardest. A
finding against an L1 and an L3 requirement shows `1`, because that is the level
at which the project already fails. `STATUS:` is `partial` when the severity
string contains "partial", else `absent`.

**No CVSS vector is emitted.** Most ASVS findings are control gaps rather than
vulnerabilities, and forcing a vector onto "the SSH validation rules are not
documented" produces a fake number. Vectors are deferred to a later increment,
for the subset that are genuine vulnerabilities.

`consolidated.md` carries a matching **Review Status** section saying the sanity
check is pending and pointing at this file — the same fact as `VFY:U`, in the
place a reader actually looks.

### `issues_cross_reference.md`

Covers the audited repo **plus every dependency repo** derived from
`supplementalData`: any supplemental namespace shaped `files:{owner}/{repo}[/path]`
is snapshotted too. A finding in `weblib` belongs against `weblib`'s issue
tracker, not the audited project's, and before this the cross-reference only
read the audited repo's issues, so those findings all read as "candidate for
filing".

Scope is **open issues, closed issues within a 12-month window, and open PRs**
(with their changed-file lists). The report lists **matches only**: one table
row per match (finding, what it matched, what that means, what the pipeline did
about it, why it matches), and one count line for the findings that matched
nothing. A project that requires private reporting gets that notice once, at
the top. The four kinds of match:

| Outcome | Meaning |
|---|---|
| **Tracked by open issue** | An open issue already tracks it. |
| **Possibly addressed by open PR** | A fix is in flight. Always "verify", never "resolved". |
| **Matches issue closed as completed** | It was fixed — the finding is stale, or the fix regressed. Check against this commit. |
| **Matches issue closed as not planned** | The team already considered and rejected this. A matching finding is very likely a false positive they have dismissed. If the audit keeps raising it, record the decision in audit guidance. |
| **Matched nothing** | Not listed; the count line covers them. |

A finding matched only to a closed issue is **not** counted as unaddressed — it
is answered, just not by anything still open.

The agent **annotates and links, never suppresses**: a wrongly-hidden finding is
worse than a duplicate. It does not modify or delete findings.

When the snapshot holds zero open issues, the report says so explicitly —
otherwise a wall of "candidate for filing" reads as if the tool found nothing,
when in fact the project simply tracks bugs elsewhere (Bugzilla, JIRA).

---

## Inputs reference

Passed to `asvs_orchestrate`.

| Input | Required | Notes |
|---|---|---|
| `sourceRepo` | yes | `owner/repo`, `owner/repo/sub/path`, or a GitHub URL (`/tree/branch/path` is parsed). |
| `sourceToken` | for private repos; **required** for the issue/PR snapshot | The GitHub GraphQL API has no anonymous access. |
| `branch` | no | Empty means the repo's default branch. Needed for projects whose `master`/`trunk` is abandoned (e.g. `apache/mina` develops on `2.2.X`). Auditing the wrong branch wastes the entire run. |
| `commit` | no | Exact ref: a commit SHA (full preferred, abbreviated accepted) or any ref the GitHub API resolves. **Wins over `branch`.** |
| `supplementalData` | no | Comma-separated extra namespaces. Both audit-guidance namespaces and dependency source namespaces. |
| `securityModelUrl` | no | Pointer to the project's canonical security / threat-model document. Also accepted as `securityProfileUrl`. |
| `outputRepo` | yes | Where reports are published. Checked before the audit starts, with `outputToken`: a repository that doesn't exist or has moved, or a token that can't push to it, stops the run with nothing audited. |
| `outputToken` | yes | PAT for `outputRepo`. |
| `outputDirectory` | yes | The user-supplied **base** only (e.g. `scans`). The pipeline builds the rest. |
| `discover` | no, default `"true"` | `false` forces single-pass mode. |
| `consolidate` | no, default `"true"` | `false` stops after the filter. |
| `level` | no | `L1`/`L2`/`L3`, or a bare `1`/`2`/`3`. Empty means all levels (L3). |
| `severityThreshold` | no | See below. |
| `guidanceSource` | no, default `"both"` | `both`, `datastore` or `memory`: where audit guidance comes from (see Scans that remember). Add it to the orchestrator's input schema once. |
| `runId` | multi-component mode only | Defaults to `{sourceRepo}:{output_directory}`. |

### Why pin `commit`

Pinning is what makes two runs comparable. On a moving branch, scoping, findings
and the discovery snapshot (keyed by commit and level) all shift underneath a
comparison. It is also **required for `ASVS_REUSE_DISCOVERY` to hit** — the
snapshot keys on the resolved commit, and on a moving branch it misses silently.
The orchestrator warns when reuse is enabled without a `commit`.

`commit` and `branch` are passed down to `asvs_download_repo` as prefixed lines
(`commit: SHA`, `branch: NAME`) specifically so they cannot collide with the
repo or token line shapes — a bare 40-character SHA would otherwise be read as a
token by that agent's `len(line) > 30 and line.isalnum()` heuristic.

### Level system

Levels come from the authoritative `asvs` data-store namespace
(`asvs:requirements:{id}` → `level`), loaded in one `get_all()` call rather than
~346 per-key gets.

`filter_sections_by_level` does two things: it drops sections above the
requested level, and it drops **any ID not present in the ASVS data store at
all**. That second check is belt-and-suspenders — discovery validates its own
output too, but this protects against manually-edited domain configs, cache
restoration, and any other source of stale or hallucinated IDs.

After the level filter, the orchestrator checks coverage explicitly: every
control at or below the requested level must appear in at least one pass. A
section discovery gave to no domain joins the domain that already audits most of
its chapter (`ASVS_UNASSIGNED_SECTIONS=domain`). `chapter` gives it a pass of its
own over the whole source, which on a large repository can take longer than the
rest of the run. If controls are *still* uncovered, the run logs a loud warning.

### Severity threshold

Optional. When set, it is injected into the audit system prompt as a hard
instruction to report only at that severity and above, with an explicit
counter-bias: *"Do NOT bias toward {THRESHOLD} as the default — CRITICAL
findings are equally in scope and must be reported as CRITICAL when the gap-type
rule applies."* It is also recorded in `consolidated.md`'s scope line.

### Cache control

`clearCache` and `cleanStaleReports` are **no longer UI inputs**. Both are
hardcoded `True`.

`clearCache=True` means every run wipes everything derived from this source for
this commit, not just the source download. Until that wipe existed, the flag
only gated the download step, so audit-cache, bundle-cache and per-commit
reports survived across runs — which meant **prompt changes silently kept
returning the previous run's findings for any cache-hit section.**

Cleared:

- `files:{source}` — source code
- `audit-cache:relevance:{asvs,bundle}-*-{src}`
- `audit-cache:analysis:{asvs,bundle}-*-{src}`
- `audit-reports:{output_directory}`
- `audit-reports-filtered:{output_directory}`

Preserved, deliberately:

- `audit-cache:inventory:v2` — one namespace, keyed by the file-set hash, so
  it naturally invalidates when files change.
- `relevance-filter-cache:{owner_repo_root}` — `owner_repo_root` can span
  multiple audited subdirs (`apache/airflow` covers `airflow-core`,
  `airflow-task-sdk`, …); wiping here would over-wipe peer subdirs. It is
  content-keyed by `profile_hash` and `batch_hash`.
- `consolidation:*` / `extraction:*` — keyed by the **push** repo, shared across
  audits, content-hashed internally.
- `audit_guidance:*` — uploaded guidance, not derived state. Survives by design.

The wipe uses `ns.clear()`, one bulk delete per namespace. The previous
per-key `delete()` loop was ~3 HTTP calls each, which on a cache-heavy namespace
could be thousands of sequential CouchDB calls blocking the worker.

Two opt-in reuse knobs, both default off:

- **`ASVS_KEEP_ANALYSIS_CACHE`** — keep the HEAVY analysis caches through the
  wipe. Safe *because* the cache key is content-addressed (batch paths +
  contents + prompt + inventory), so a hit can only ever be the same analysis of
  the same code. **Do not turn it on after editing an audit prompt** — that is
  exactly the hazard `clearCache` exists for. Relevance caches are not
  content-keyed and are always cleared regardless.
- **`ASVS_REUSE_DISCOVERY`** — reuse the discovery saved for this repo, commit
  and level instead of running discover. Every successful discovery is saved to
  `discovery-snapshots:{sourceRepo}` under key `{commit_hash}:{level}`, and reuse
  only happens for a resolved commit, never `latest`. **Turn it off after
  changing discover itself.**

With both on, a rerun after downstream-only changes (filter, consolidate)
re-audits nothing, and A/B comparisons of downstream changes stop inheriting
scoping variance.

### Stale report cleanup

Step 3.5. Discovery runs at a non-zero temperature, so it reassigns ASVS
sections to different domains across runs. Old per-section reports then remain
under their previous domain prefixes even though this run produced fresh reports
under different ones. These orphans accumulate and confuse consolidate-only
reruns, QA scripts and finding-count tools.

Cleanup removes any key in `audit-reports:{output_directory}` whose
pass-prefix is not in this run's set, via one bulk `delete_many`. It **never
runs when there were audit failures** — something may have gone wrong, and the
remedy is not to compound it by deleting. Cleanup failures are logged and do not
block consolidation.

---

## Audit guidance

Audit guidance is project-maintained prose that tells the pipeline what the
project has already decided. It is passed via `supplementalData` as
`audit_guidance:{project}` namespaces and reaches `asvs_relevance_filter` as
`audit_guidance_namespaces`. Other `supplementalData` namespaces
(`deploy_config:*`, a dependency's `files:*`) are code the audit reads beside
the repo, not guidance: `metadata.yml` lists them as
`supplemental_code_namespaces`.

**Guidance is passed raw. Security profiling is synthesized.** That asymmetry is
deliberate: the profile is one document the analysis agents and the filter all
read, so it is built once in Step 1.5; guidance is evidence the filter cites
directly.

### Namespace validation

The filter validates every guidance namespace against the repo being audited,
because of a production bug: a stale `supplementalData` value carried airflow's
guidance namespace into a **log4net** audit, so airflow's "DAG authors are
trusted" policy was applied to a .NET logging library and dropped legitimate
findings.

The rule:

- Org-level guidance (`audit_guidance:apache`) is allowed for any `apache/*` repo.
- Project-level guidance (`audit_guidance:airflow`) is allowed only for the
  airflow repo and its subdirectories.
- Namespaces not starting with `audit_guidance:` pass through unchecked — they
  are not subject to this convention.

Rejections are logged per namespace with the remedy spelled out
(`supplementalData=audit_guidance:{base_part}`).

### Guidance citations are not gaps

When a drop cites an existing `audit_guidance` file by name, it is **not** an
inferred gap and does not belong in `_suggested_audit_guidance.md`. The filter
matches `audit_guidance:{project}::{file}.md` citations and excludes them from
the suggestion set, so the suggestions file stays a list of things the project
has *not* yet written down.

### The guidance agents

The orchestrator calls both (see Scans that remember); they can also be run
on their own.

`asvs_guidance_propose` writes each file of an `audit_guidance:` namespace, or
pasted text such as a past run's `_suggested_audit_guidance.md`, as a guidance
proposal in triage, with its source named, once. Input:
`{"repo": "owner/repo", "namespaces": [...], "texts": [{"name", "content"}]}`.

`asvs_guidance_digest` drafts one digest per repo from its guidance and every
disposition on its findings (and, optionally, legacy namespaces), for a person
to accept in triage. Rules cite the records they rest on; code drops a rule
that cites nothing given and any path no cited record names, and lists a
single wrong finding as a known false positive rather than a pattern. A new
version is written only when the rules changed. Input:
`{"repo": "owner/repo", "audited": [...], "namespaces": [...]}`. Env:
`ASVS_MEDIUM_*`, `ASVS_DIGEST_MAX_TOKENS`, `ASVS_DIGEST_TIMEOUT`.

`asvs_guidance_upload` and `asvs_guidance_ingest` are peer agents that populate
and normalize the `audit_guidance:*` namespaces. `asvs_guidance_upload` takes
project-supplied guidance documents into the data store;
`asvs_guidance_ingest` normalizes them for the filter to read. Their source is
not present in this tree and the behaviour above is described only as the
consuming agents observe it.

---

## Architecture

### Three model tiers

Every LLM call
resolves through one of three env-driven tiers.

| Tier | Job | Call sites |
|---|---|---|
| **HEAVY** | Deep analysis and hard reasoning over large inputs. | `asvs_audit` + `asvs_bundle` deep-analysis batches; the audit synthesis pass (`ASVS_AUDIT_SYNTHESIS_TIER`, default `HEAVY`); `asvs_consolidate`'s HEAVY call. |
| **MEDIUM** | The workhorse: inventory, scoping, selection, merging, adjudication. | `asvs_discover` (all call sites); `asvs_bundle`'s per-bundle file selection; `asvs_consolidate` extract / merge / render; all three `asvs_relevance_filter` call sites; `asvs_security_profile`; `asvs_compare_open_issues_prs`. |
| **LIGHT** | Cheap per-file scoring and classification. | Relevance scoring in `asvs_audit` / `asvs_bundle`; the code-inventory pass when `ASVS_AUDIT_INVENTORY_TIER=LIGHT`. |

Each tier resolves seven variables:

```
ASVS_{HEAVY,MEDIUM,LIGHT}_{PROVIDER,MODEL,MAX_TOKENS,REASONING,TEMPERATURE,TIMEOUT,CONCURRENCY}
```

Which tiers an agent loads depends on what it calls:

| Agent | Tiers loaded |
|---|---|
| `asvs_orchestrate` | HEAVY, MEDIUM, LIGHT (for fail-fast + logging only) |
| `asvs_audit`, `asvs_bundle` | HEAVY, MEDIUM, LIGHT |
| `asvs_consolidate` | HEAVY, MEDIUM |
| `asvs_discover`, `asvs_relevance_filter`, `asvs_security_profile`, `asvs_compare_open_issues_prs` | MEDIUM |

**Agents have no fallback defaults for tier config.** `_env_str` appends every
unset name to a `_missing` list, and `_load_tiers` raises once at startup with
the complete list:

```
[asvs_bundle] MISSING REQUIRED ENVIRONMENT VARIABLES (3):
  - ASVS_HEAVY_MAX_TOKENS
  - ASVS_HEAVY_PROVIDER
  - ASVS_LIGHT_TIMEOUT

These agents have no fallback defaults by design: config
lives in env, not in code. ...
```

This is the whole point of the design: config lives in env, not in code, and a
run either has a complete configuration or does not start.

**`none` means omit.** For `*_REASONING` and `*_TEMPERATURE`, a value of `none`,
`off` or empty drops the parameter rather than sending the literal string. This
is **not a no-op**: `llm_service` translates a missing `reasoning_effort` into
`enable_thinking=false` for llmao providers and turns adaptive thinking off for
newer Claude models.

Temperature-versus-thinking is reconciled inside Governor's `llm_service` from
each model's own config (`rejects_temperature[_with_thinking]`,
`requires_nonzero_temperature_with_thinking`). It used to be a provider-name
rule copied into every agent; it is not the agents' business any more.

**Current deployment is all self-hosted via provider `llmao`** — see
[Environment configuration](#environment-configuration).

### Token accounting

`count_tokens()` / `count_message_tokens()` route to `litellm.token_counter()`.
litellm has **no tokenizer for any llmao model** and silently falls back to
OpenAI's `cl100k_base`. Measured on the same text: `llmao/qwen3.8-27b`,
`llmao/gemma4-26b`, `openai/gpt-4` and `anthropic/claude-*` all return 41,934.

So every pre-flight size check in the pipeline was measured against a tokenizer
that was not the one serving the request, and the resulting error arrives from
the server, *after* the prompt is built.

The divergence that matters is digits. cl100k encodes a run of *n* digits as
`ceil(n/3)` tokens; Qwen3 and Llama-3 pre-tokenizers split the run into *n*
single-digit tokens. On `a Rust project` — constant tables and
expected-value asserts almost end to end — a HEAVY batch counted at ~60k was
really ~99k. It cleared the 0.80 prompt ceiling and vLLM refused it: *"your
prompt contains at least 99073 input tokens, for a total of at least 131073"*.
Nothing in the pipeline could have seen that coming, because the pipeline was
measuring in the wrong units.

`est_tokens()` and `est_msg_tokens()` are the corrected counters. **Use them for
anything that decides how much to send**; the raw `count_tokens` is still right
for reporting what a provider billed. They:

1. Take the raw litellm count.
2. Return it unchanged if the provider is in `ASVS_TOKEN_EXACT_PROVIDERS` — the
   providers litellm genuinely tokenizes.
3. Otherwise add `n - ceil(n/3)` per digit run, which is **derived from the two
   pre-tokenizers rather than tuned** (0.0% error on the tables above, +1.2% on
   hex) and costs nothing on text with no digits.
4. Multiply by `ASVS_TOKEN_SAFETY_FACTOR` (default 1.05, clamped to ≥ 1.0) to
   cover the residual — the rest of Qwen's BPE is not cl100k, and that part is
   *not* measured, because the real tokenizer needs a HuggingFace download the
   agent host does not have.

`ASVS_TOKEN_EXACT_PROVIDERS` is **declared, not inferred from the model name**.
A name cannot tell you what tokenizer a gateway uses — that was the mistake
`_supports_prompt_caching` made (`"claude" in model.lower()`), and the reason
every self-hosted `cache_prefix` was silently discarded for months. `llmao` is
deliberately absent from the default list.

Read by four agents: `asvs_audit`, `asvs_bundle`, `asvs_consolidate`,
`asvs_discover`. Set them on the orchestrator and let the chain inherit.

### Pass parallelism and section bundling

Three optimizations carry most of the pipeline's throughput:

- **T1 — pass-parallel dispatch.** Sections dispatch in parallel via
  `asyncio.gather` behind an `ASVS_PASS_CONCURRENCY` semaphore. The original ran
  sections strictly sequentially. This was a 70%+ reduction on its own.
- **T4 — bundled dispatch.** When a discovery pass has multiple ASVS sections
  sharing the same file scope, they go in one multi-section call to
  `asvs_bundle` and the response is split back out per-section before storage.
- **T12 — skip discovery for tiny repos.** A single `"all"` pass with no domain
  partition.

**T12 fires only when all three conditions hold**: the repo is under
`ASVS_TINY_REPO_LOC_THRESHOLD`, **and** the post-level-filter section count is
under 100, **and** the caller did not explicitly ask for discovery. T12 started
as an L1 optimization — small repos with ~70 sections gain little and discovery
adds 30-60s. But at L3 with ~345 sections discovery's output is not optional:
it is the *only* thing producing domain groupings small enough for consolidate
to fit its context window. Without it, L3 falls back to a single bucket of 345
sections and the run dies on a context-window error. When discovery is skipped
but the section count is still high, consolidate falls back to ASVS
chapter-based grouping (`ch01`…`ch16`) instead.

**Bundle chunking folds short remainders.** A remainder smaller than
`ASVS_BUNDLE_MIN_SECTIONS` is folded into the previous bundle rather than
running alone, because every work item re-reads the domain's whole file set, so
a lone leftover section costs as much as a full bundle. On one run crypto's 7
sections split 6 + 1 and the single section re-read 38 files in 8 HEAVY batches;
folded, it is one bundle of 7.

**Largest work first.** Work items wait on the semaphore in list order, and
discover lists domains smallest-first, so the longest bundles used to start
last — one run ended with two large bundles on a box that had been serving 12.
Dispatch is now sorted by the domain's estimated lines, descending
(longest-processing-time-first scheduling). Report directories keep discover's
order; only dispatch order changes.

### Per-bundle file selection

A domain's file set is scoped for the whole domain, but a bundle audits 3-6 of
its requirements — and every bundle re-reads all of it. One run spent **1,030
HEAVY batches on 71 work items** because a 131-file domain was read once per
bundle. Most of those files have nothing to do with, say, the three logging
requirements in front of this bundle.

So one **MEDIUM** call picks the files these sections actually need, from the
file list plus the code inventory that was just built. Only the chosen files are
analysed; the **inventory still covers the whole domain**, so the model keeps its
map of everything it is not reading. Supplemental files are always kept.

Selection only runs when there are more than `max(ASVS_BUNDLE_SELECT_MIN_FILES, 12)`
primary files. The prompt biases hard toward recall: *"When unsure about a file,
INCLUDE it: missing the file that holds the defect is far worse than reading one
file too many."*

Guards:

- **Path resolution is exact-then-tail, and refuses ambiguity.** A model-named
  path is matched exactly, then by unique `/`-suffix, then by unique basename.
  Two crates with the same file name must not collapse into one, so ambiguous
  tails are refused rather than guessed. Unmatched paths are logged and ignored.
- **A floor on usable selections.** Fewer than `ASVS_BUNDLE_SELECT_MIN_FILES`
  resolved files and the answer is discarded and all files used — recall over
  cost, deliberately.
- **Attempt 2 turns thinking off.** On a prompt this size — the whole code
  inventory, every path in scope, and the requirement text — `gemma4-26b` spends
  its entire `max_tokens` budget on reasoning and returns an **empty
  completion**. That is the one documented failure mode for this model in this
  pipeline, and `asvs_discover` hits it on its domain call and fixes it the same
  way. It cost **42 of 60 bundles their selection** on one run: 43 "no usable
  answer" and *zero* JSON errors, so the replies were not malformed — they were
  not there. A second identical attempt is no likelier to answer than the first,
  which is why an earlier plain retry bought nothing. **A retry only earns its
  10 seconds if it changes something.** Raising
  `ASVS_BUNDLE_SELECT_ATTEMPTS` above 2 adds attempts identical to attempt 2.
  `ASVS_BUNDLE_SELECT_REASONING=none` skips the doomed first attempt on a
  model that always fails it.
- **The reply head is logged on failure.** Without it, an empty completion, a
  parse failure and a path-shape mismatch are indistinguishable in the log.

Disabling selection (`ASVS_BUNDLE_FILE_SELECTION=false`) makes every bundle read
every file its domain scoped — which is what the broken step was doing by
accident for 70% of one run, and most of why its Step 3 took 98.7 minutes.

### HEAVY batch budgets, and the fit ladder

Input budget per HEAVY call is `ASVS_HEAVY_INPUT_FRACTION` of the model's
context window (default 0.40), **clamped** so input + `max_tokens` + a 4k margin
still fit. Asking for more is capped with a log line rather than producing calls
the server rejects. Three derived values key off it:

```
SAFE_OPUS_LIMIT  = INPUT_FRACTION × HEAVY_CONTEXT
_base_inv_cap    = 0.15 × SAFE_OPUS_LIMIT
_min_code_tokens = max(4096, 0.25 × SAFE_OPUS_LIMIT)
```

The **inventory** is each batch's map of the domain's files outside that batch —
what lets it reason across files it cannot see. It used to be capped at 15% of
the input limit and cut from the tail, dropping 20-42% of it on every bundle of
one run once scoping widened, while each call left the window's slack unused. It
may now grow into that slack up to `ASVS_INVENTORY_WINDOW_FRACTION` of the whole
window (default 0.15). When it is still over, the cut is line-wise and the
**omitted files are named** — so the model knows they exist and are in scope
rather than silently never hearing of them.

An **in-scope path list** is appended to the shared prefix. A path costs ~7
tokens where a file costs thousands, so every pass can cheaply know what exists.
It exists because of a specific failure: one run produced *"the admin routes are
located in `app/admin.py`, which was not included in the provided source
files"* as a **finding**, with a made-up path (the real module is
`app/admin/__init__.py`), when the module was in the audit and simply not in
that pass. That is an unverified requirement, not a failed one. The prompt
beside the list says so explicitly: never report a file as absent, never infer a
control does not exist because you cannot see its file — say INCONCLUSIVE and
name the file that would settle it.

**And the list is capped**, which it originally was not. Cheap per entry is dear
in bulk: 9,700 paths is ~67,900 tokens against a 77,600 prompt ceiling, so
system prompt + inventory + list alone leaves *no* room for code — and it rides
in the shared prefix of every heavy call in the bundle, so no amount of
splitting the files can make a batch fit. Room for code is reserved first
(`_min_code_tokens`), the list gets what is left, the tail is dropped (it is in
discover's relevance order, so least relevant), and the count not shown is
stated. Cutting silently would defeat the point.

The content budget then **charges the inventory honestly**: the real inventory
cost, crediting back only the slack it is entitled to. Where the old formula was
safe this is algebraically identical; where it was not, this shrinks the content
budget instead of overflowing the window. The budget never grows, so no batch
gets bigger than before.

When an assembled batch still exceeds the 0.80 prompt ceiling, `_heavy_send`
walks a four-step ladder, re-measuring after every split:

```
1. fits                   -> send it
2. >1 file, prefix fits   -> halve and recurse
3. prefix alone overflows  -> slim prefix: the system prompt alone,
   or down to one file        no inventory, logged
4. one file, still over   -> truncate it to fit, and tell the model
                             where it was cut
```

The order of sacrifice is deliberate: **the code is what we were asked to audit;
the inventory is there to help it reason about the files it cannot see.** The old
shape split once and never re-measured — it halved the files, re-sent the same
full prefix with each half, and returned. A half still over the ceiling was sent
anyway and refused; and when the *prefix* was what overflowed, halving the files
changed nothing, so both halves failed identically and the batch was lost whole.

Step 4 logs `WARN` rather than passing quietly: a file big enough to need
truncation is exactly the kind that hides things. The truncation note tells the
model its own blind spot — *"Everything after this point was NOT analysed. Do
not conclude a control is absent from what you cannot see here — say
INCONCLUSIVE and name this file."*

**Failures yield sentinels, not exceptions**, so surviving siblings still produce
output. And **sentinels are ordered last** in a joined result: the post-gather
filter drops anything starting `[Analysis failed`, so a failed first half used to
take its working sibling down with it. The sentinel text is kept — a lost half is
not a half that found nothing — but placed behind the analysis where the filter
cannot mistake it for the whole batch.

Batch log lines **name the files**. The old line reported a batch's size and not
its identity (`118395 tokens, 1 files`), so when a batch blew the context window
35 times on one run, the log recorded that it happened and never which file did
it; identifying it afterwards took token arithmetic across bundles and three
wrong answers. A batch of three or fewer names them all; a larger one names the
file carrying the most of it, which is the one that will split or truncate.

### Prefix caching

The invariant text — analysis system prompt + code inventory — is the same for
every batch of a bundle; only the source files vary. It used to be sent as
`system_prompt + user_template + FILES + inventory`, so the inventory *trailed*
the variable file text and no two batches shared more than the system prompt.
vLLM's automatic prefix caching only reuses an identical **leading** token run,
so the inventory was re-prefilled on every self-hosted batch.

It now goes through `cache_prefix`, which `llm_service` guarantees to deliver: a
`cache_control` block on providers that cache (~10% input cost on a hit), and
prepended to the message on those that don't (llmao) — where it leads the prompt
so vLLM prefix-matches it across batches. The message carries **only** the
variable part: `llm_service`'s Claude path does not dedupe, so inlining the
prefix as well would send it twice.

`_run_metrics.md` and `metadata.yml`'s `heavy_prefix_cache_hit_rate` are how you
tell whether this is working.

### Findings are checked against the source

The code that protects a route is often in a file the auditing call never saw. Two
steps deal with that, on by default for bundles of any size.

**Central controls** (`ASVS_CENTRAL_CONTROLS`). A program finds the functions a
bundle's routes and callers all go through, and shows their source in every HEAVY
prompt, up to `ASVS_CENTRAL_CONTROLS_TOKENS`.

**The source check** (`ASVS_VERIFY_ABSENCE`). Each finding at or above
`ASVS_VERIFY_MIN_SEVERITY` goes back to a model with the code it names, what
calls it, what it calls and what guards it. Before a finding is confirmed, a
program also searches the whole source for:

- the strings a control would contain
- places that remove or overwrite a value the finding says the client controls
- the control that decides by route, shown in full
- limits and headers set in configuration files and documents

A finding is withdrawn only when the lines that settle it are quoted, the quote is
really in the source, and a second look agrees. Withdrawn findings are listed in
`_withdrawn_findings.md`. A limit that is only documented never withdraws a
finding: it is marked "not settled", with the document named.

The log says `source check: on` at the start of each bundle, and how many findings
were confirmed, withdrawn and not settled at the end. The check is a model's
judgment too, and it is sometimes wrong in both directions.

### Partial coverage propagates

When some but not all HEAVY batches of a bundle fail (typically a tier timeout),
the survivors cover only a **subset** of files — so a section showing zero
findings may reflect un-analysed code.

`asvs_bundle` (and `asvs_audit`) prepend a marker to **every** section's report
in that bundle:

```
> **⚠️ ANALYSIS INCOMPLETE — 2 of 8 analysis batches failed (likely
> HEAVY-tier timeout).**
> The files in the failed batch(es) were NOT analyzed. A result of
> "no findings" may reflect un-analyzed code, not verified-clean code.
> Re-run before treating as audited.
```

The marker is applied **after** the per-section split, not to the combined
analysis: the splitter keeps only text under section headings, so a prefix above
the first heading would be discarded.

`asvs_consolidate` detects `ANALYSIS INCOMPLETE` in the first 2000 characters of
each stored report and tracks those sections **separately from pipeline
failures**:

> **Partial coverage is not a pipeline failure, and it is not nothing.**

The findings in such a report are real; what is unreliable is the *absence* of
findings. The failure-pattern list only knows total failures — stubs with no
audit content — so this marker fell through every check. On one run it was set on
**203 of 343 sections** and the published report said "Pipeline-failure sections:
0" and carried no caveat anywhere. The pipeline knew; the artifact did not say.
That is the difference between a run that can be shared and one that cannot, and
it is why this is tracked separately rather than folded into the failure patterns
— marking these sections ERROR would discard findings that are perfectly good.

It surfaces in two places. The run log:

```
Partial-coverage sections: 203
  *** 203 section(s) were audited without all of their files; a PASS in
      these is not a verified pass ***
```

And **in the artifact**, as a `### Sections With Partial Coverage` block in
`consolidated.md` — because a reader looking for how much of the code was
actually read looks there, not in the log.

### Deterministic data beats LLM tail prompts

Sections 4, 5 and 6 of `consolidated.md` (Positive Security Controls, ASVS
Compliance Summary, Cross-Reference Matrix) used to be LLM-generated from a
minimal data summary. That produced four distinct hallucination classes:

1. **Invented "Affected Components".** The data summary fed to the model didn't
   include `finding.affected_files`, so it filled the cell with
   plausible-sounding paths — FAB provider files cited for SimpleAuthManager
   findings, `www/` paths cited for `api_fastapi` findings. The reader trusted
   them and they were wrong.
2. **ASVS v4 chapter names paired with v5 section numbers** — "V7: Error Handling
   and Logging" labelling rows for 7.2.x Session Management. The model defaulted
   to training-data chapter titles rather than the actual `chapter_name` values
   already loaded into `chapters_cache`.
3. **Off-by-one totals** ("7 Low, 2 Medium" when the actual count was 8 + 2 =
   10). The model was re-counting from a partial JSON instead of reading
   `severity_counts`, which is exact.
4. **Fabricated per-requirement Notes** — prose like "Jinja2 auto-escaping
   enabled" with no evidence anywhere in the extracted data, because the
   extraction schema doesn't capture per-section reasoning.

All three sections are now rendered from data the pipeline already holds:
`asvs_context`, `all_findings`, `all_asvs_statuses`, `all_positive_controls`,
`severity_counts`. The Notes column shows **only** `See FINDING-XXX`
cross-references.

**The convention: if the pipeline already has the data, render it. Do not ask a
model to restate it.** The same rule drives the deterministic `issues.md`
preamble, the deterministic per-finding fallback when issue generation fails or
omits IDs, the deterministic status counts, and the whole CVSS++ annotation
layer.

### Code-fence damage is detected, never repaired

The model sometimes writes a proof-of-concept block's **closing** ``` without
its opening one. Markdown then reads that fence as an *opening* fence, and the
Remediation heading, the next finding's table and everything after render as one
code block until the next fence. One run lost FINDING-046 through 049 that way.
Whole-file fence parity stayed even, so nothing caught it.

`_fence_damaged_findings` reports which findings are affected. **Repair was tried
and rejected:** inserting a missing opening fence, or deleting a stray one,
changes parity for every block downstream, and on that run's report both turned 7
damaged spots into more than 160. *A report that names its damaged findings can
be fixed by hand or re-run; one that has been silently rewritten cannot be
trusted at all.*

Fence-damaged findings also get `CNF:L` in `_cvss_annotations.md`.

---

## Redaction and disclosure

### Reports are not redacted

`asvs_orchestrate` publishes the whole report to one place, `outputRepo`. **Use a
private repository.** The log says `Publishing (unredacted) to: {output_repo}`.

### Logs are redacted

`asvs_consolidate._redact_secrets` scrubs **logs**, not reports. It runs over
the bounded input preview before anything is printed:

- `github_pat_*` → `github_pat_<REDACTED>`
- `ghp_` / `ghs_` / `ghu_` / `gho_` / `ghr_` → first 4 chars + `<REDACTED>`
- `pat:` / `token:` / `authorization:` line forms → `<REDACTED>`
- `Bearer <value>` → `Bearer <REDACTED>`

The prefix is deliberately preserved so debug output stays useful. **Never log
raw input**; the preview is bounded *and* redacted.

### Private disclosure policy carve-out

`asvs_consolidate` reads the synthesized security profile for the audited repo
and looks for markers of a private-reporting policy — `do not open public`,
`report privately`, `security@apache.org`, `private vulnerability report`, and
peers. When one is found, the matched line is quoted at the top of `issues.md`
behind a banner:

> **DO NOT OPEN THESE AS PUBLIC ISSUES.**
>
> This project's own security policy requires private reporting:
> …
>
> Every finding below is unverified (`PRV:L`, `VFY:U` — see
> `_cvss_annotations.md`). Filing one publicly would disclose a suspected
> vulnerability against the project's policy, and possibly one that is not
> real. Route anything you judge credible through the private channel named
> above. These drafts are triage material, not issues to file.

A failure to read the profile is non-fatal and logged: `issues.md` then carries
no policy banner.

### The defense-in-depth escape hatch

`asvs_relevance_filter`'s prompt forbids resurrecting a scope-carved-out finding
as a Low "defense-in-depth gap". A post-pass catches the pattern anyway.
Detection requires all three of:

1. the description acknowledges a profile carve-out applies (one of ~16 phrases:
   `trust boundary`, `out of scope`, `delegated to`, `deployer's
   responsibility`, `dev-only`, `documented design decision`, …),
2. the description invokes defense-in-depth framing,
3. the surviving severity is Low or Info.

Matches move from kept to dropped with
`confidence=medium`, so they land in `_review_queue.md` rather than being
silently scrubbed.

A sibling pass drops **Informational findings that describe an absence** ("not
applicable", "no X in this codebase", "delegated to") rather than a real code
defect. Per the audit prompt's severity calibration, Informational is reserved
for the downgrade-from-Low case — a real bug with no exploit path. Absences
belong in N/A coverage, not the findings list.

---

## Memory

With `ASVS_MEMORY=true`, a run copies what it learns into Governor memory, where it can be searched, recalled and reviewed on the Memory
page. The data store stays the source of truth: every agent still reads and
writes it exactly as before, and with the flag off nothing touches memory.

| What | Written by | Type | Origin | On a later run |
|---|---|---|---|---|
| Security profile | `asvs_security_profile` | convention | `asvs:security-profile:{owner/repo}` | supersedes the last, if it changed |
| Domain map | `asvs_discover` | method | `asvs:domain-map:{source}` | supersedes the last, if it changed |
| False-positive guidance | `asvs_discover` | convention | `asvs:fp-guidance:{source}` | supersedes the last, if it changed |
| Each new finding above Informational, with its evidence for triage | `asvs_compare_open_issues_prs` | fact | `asvs:finding:{source}` | a finding an earlier scan found (the same weakness, high confidence) is not written again: the earlier entry is marked seen again |
| Proposed guidance: a match to an issue closed as not planned | `asvs_compare_open_issues_prs` | decision | `proposal:guidance:{owner/repo}` | added, unless that summary was proposed before |
| Proposed guidance: a finding disputed while patching | `asvs_propose_patches` | convention | `proposal:guidance:{owner/repo}` | added, unless that summary was proposed before |
| The patch step's verdict on each finding | `asvs_propose_patches` | — | on the finding's index row | — |

`{source}` is `owner/repo[/path]`. Findings cite the commit and lines as
GitHub links. Entries are written at raw trust as `agent:<agent> (model: <model>)`.

The orchestrator checks at start that Governor has memory on and that the
person running it may write memory (a site admin or a `MEMORY_WRITERS` uid),
and stops with an error if not, rather than an hour later. It then logs how
many entries memory already holds for the repo, and a recalled brief of them.

A failed copy is logged and skipped; it never fails a run.

### Scans that remember

A person
decides on each finding on Governor's Findings page, or on the run's own page: valid, duplicate, or not
an issue. A reason can be kept as guidance, scoped to the repo.
Later scans read it.

**Guidance in.** Unless `guidanceSource` is `datastore`, the orchestrator asks
memory for the repo's guidance (`memory.guidance(repo, "asvs")`: a person's at
any tier, an agent's once curated, `ASVS_GUIDANCE_MIN_TRUST=curated` to ask
curation of all) and writes it to `audit_guidance:memory:{owner/repo}@{commit}`,
which audit, bundle and the relevance filter read like any guidance namespace.

| File | What |
|---|---|
| `memory-<id>.md` | One guidance entry. Always use (type `policy`) entries go in whole. The others go in only without an accepted digest, newest first, up to `ASVS_GUIDANCE_MAX_CHARS` (30000) |
| `memory-digest.md` | The accepted digest, in place of the other entries |
| `memory-dismissed.md` | Findings a person decided before as a false positive, duplicate or by design, with the reason |

With `guidanceSource=both` (the default) an entry imported from a data-store
file the run already loads is skipped. `memory` drops the data store's
`audit_guidance:` namespaces. Discovery classifies source only and reads no
guidance either way. `metadata.yml` records `guidance_source`,
`guidance_memory_entries`, `guidance_digest` and `guidance_earlier_decisions`.
The filter records the memory entries its drops cite.

**Matching.** `asvs_compare_open_issues_prs` compares each finding with the
repo's earlier findings in memory, decided or not, and with the run's other
findings, beside issues and PRs, in the same strict model call. An earlier
decision applies only for a high-confidence match below High severity none
of whose files changed since the commit it was made at (checked with one
GitHub compare per commit, using `sourceToken`). Then the patch step skips
the finding and moves it, text and all, to a **Previously decided** appendix
of `consolidated.md` and `issues.md`. Otherwise the earlier decision is a
suggestion in triage. Of two same-run findings that are the same, the later
is the duplicate. Each finding's **Known** line says what was matched.

**Upkeep.** Nobody runs the guidance agents by hand. At the start of each
scan the orchestrator calls `asvs_guidance_digest` when people decided findings
or wrote guidance since the accepted digest (or there is none yet), so a new
version is waiting in triage; that scan still uses the accepted one. Legacy
namespaces listed in `ASVS_GUIDANCE_PROPOSE_NAMESPACES` go to
`asvs_guidance_propose`, which proposes each file once. Only listed ones:
private guidance stays out of memory until who may read it is settled.
`ASVS_GUIDANCE_UPKEEP=false` turns both off.

**Proposals.** Matches to issues closed as not planned and findings disputed
while patching propose guidance. The cross-reference lists them under
Suggested guidance. Nothing reaches a scan until a person accepts it.

## Environment configuration

Importing the pipeline sets these on **`asvs_orchestrate`** from
`agents/env/asvs_orchestrate.env`, and the agents it calls inherit them. Five
agents have a small env file of their own. Importing again sets every value back to
the one in the file.

Precedence, innermost wins:

```
callee agent's own env_vars  >  caller's env_vars  >  real process environ
```

So a value set directly on e.g. `asvs_relevance_filter` **overrides** the
orchestrator's. Check the agent's own panel before assuming the reference file is
the effective value — this has bitten before
(`ASVS_FILTER_SCORE_REASONING`, `ASVS_FILTER_TRIAGE_MAX_TOKENS`).

### Required — tier config

No defaults. Every one of these must be set.

| Variable | Current value (all-self-hosted) |
|---|---|
| `ASVS_HEAVY_PROVIDER` / `_MODEL` | `llmao` / `qwen3.8-27b` |
| `ASVS_HEAVY_MAX_TOKENS` | `32000` |
| `ASVS_HEAVY_REASONING` | `medium` |
| `ASVS_HEAVY_TEMPERATURE` | `1` |
| `ASVS_HEAVY_TIMEOUT` | `2700` |
| `ASVS_HEAVY_CONCURRENCY` | `3` |
| `ASVS_MEDIUM_PROVIDER` / `_MODEL` | `llmao` / `gemma4-26b` |
| `ASVS_MEDIUM_MAX_TOKENS` | `16000` |
| `ASVS_MEDIUM_REASONING` | `medium` |
| `ASVS_MEDIUM_TEMPERATURE` | `0.7` |
| `ASVS_MEDIUM_TIMEOUT` | `900` |
| `ASVS_MEDIUM_CONCURRENCY` | `3` |
| `ASVS_LIGHT_PROVIDER` / `_MODEL` | `llmao` / `qwen3-8b` |
| `ASVS_LIGHT_MAX_TOKENS` | `8192` |
| `ASVS_LIGHT_REASONING` | `none` |
| `ASVS_LIGHT_TEMPERATURE` | `0.3` |
| `ASVS_LIGHT_TIMEOUT` | `300` |
| `ASVS_LIGHT_CONCURRENCY` | `4` |

Three hard-won notes from the reference file:

- **On llmao there is no graded reasoning scale.** The switch underneath is
  vLLM's `enable_thinking`, a boolean, so `medium`, `high` and `enable` are the
  same thing. The words are kept because they read as intent and cost nothing.
- **Do not set temperature 0 on a tier with reasoning on.** Self-hosted vLLM
  accepts temperature and `enable_thinking` together, and reasoning models
  actively *need* a non-zero temperature — 0.0 drives them into repetition loops
  inside the thinking block. The temperature-drop that protects Bedrock is scoped
  to `bedrock` / `anthropic`; llmao is deliberately outside
  it, so nothing saves you.
- **`ASVS_LIGHT_REASONING=none` is load-bearing.** `qwen3-8b` thinks by default
  and heavily — measured at 3,481 characters of reasoning on "what is 17 × 23",
  exhausting its budget and returning **no content at all**, HTTP 200, no error.
  A LIGHT tier with reasoning on does not degrade; it returns nothing.

### Required — per-call-site overrides

Each agent declares these in its `_load_tiers` extras, so a missing one fails at
startup for that agent.

| Variable | Read by | Current |
|---|---|---|
| `ASVS_AUDIT_CONSOLIDATION_MAX_TOKENS` | audit, bundle | `16000` |
| `ASVS_AUDIT_CONSOLIDATION_TIMEOUT` | audit, bundle | `600` |
| `ASVS_AUDIT_CONSOLIDATION2_MAX_TOKENS` | audit, bundle | `16000` |
| `ASVS_AUDIT_CONSOLIDATION2_TIMEOUT` | audit, bundle | `600` |
| `ASVS_AUDIT_INVENTORY_TIMEOUT` | audit, bundle | `600` |
| `ASVS_AUDIT_UTILITY_TIMEOUT` | audit, bundle | `120` |
| `ASVS_AUDIT_SYNTHESIS_TIER` | audit, bundle | `HEAVY` — must be `HEAVY`, `MEDIUM` or `LIGHT` |
| `ASVS_DISCOVER_CLASSIFY_TIMEOUT` | discover | `300` |
| `ASVS_DISCOVER_DOMAIN_MAX_TOKENS` | discover | `16000` |
| `ASVS_DISCOVER_DOMAIN_TIMEOUT` | discover | `900` |
| `ASVS_DISCOVER_FP_TIMEOUT` | discover | `300` |
| `ASVS_DISCOVER_MAX_FILES_PER_BATCH` | discover | `1200` |
| `ASVS_DISCOVER_SCOPE_MAX_TOKENS` | discover | `16000` |
| `ASVS_DISCOVER_SCOPE_TIMEOUT` | discover | `600` |
| `ASVS_CONSOLIDATE_EXTRACT_TIMEOUT` | consolidate | `600` |
| `ASVS_CONSOLIDATE_EXTRACT_CONCURRENCY` | consolidate | `8` |
| `ASVS_CONSOLIDATE_MERGE_MAX_TOKENS` | consolidate | `32000` |
| `ASVS_CONSOLIDATE_MERGE_TIMEOUT` | consolidate | `1800` |
| `ASVS_CONSOLIDATE_CONSOLIDATION_CONCURRENCY` | consolidate | `5` |
| `ASVS_CONSOLIDATE_HEAVY_MAX_TOKENS` | consolidate | `32000` |
| `ASVS_CONSOLIDATE_HEAVY_TIMEOUT` | consolidate | `900` |
| `ASVS_CONSOLIDATE_UTILITY_TIMEOUT` | consolidate | `120` |
| `ASVS_FILTER_SCORE_MAX_TOKENS` / `_REASONING` / `_TIMEOUT` | relevance_filter | `8000` / `low` / `300` |
| `ASVS_FILTER_PROFILE_MAX_TOKENS` / `_REASONING` / `_TIMEOUT` | relevance_filter, security_profile | `4096` / `none` / `600` |
| `ASVS_FILTER_TRIAGE_MAX_TOKENS` / `_REASONING` / `_TIMEOUT` | relevance_filter | `16000` / `medium` / `900` |
| `ASVS_FILTER_CONCURRENCY` | relevance_filter | `4` |
| `ASVS_COMPARE_MAX_TOKENS` / `_TIMEOUT` | compare_open_issues_prs | `4096` / `120` |
| `ASVS_DIGEST_MAX_TOKENS` / `_TIMEOUT` | guidance_digest | `8192` / `600`; `16000` with gemma4 on the medium tier, whose reasoning can use 8192 alone |

`asvs_relevance_filter` has three call sites that do not match any single tier —
they run three different `(effort, max_tokens, timeout)` shapes. Rather than
invent a fourth tier for one agent, each site is an explicit named override off
MEDIUM. All ten of its extras are required.

### Required — orchestrator knobs

| Variable | Current | Notes |
|---|---|---|
| `ASVS_PASS_CONCURRENCY` | `4` | **Multiplies with every per-tier concurrency.** The fleet sees the sum. |
| `ASVS_BUNDLE_MAX_SECTIONS` | `6` | Max sections per bundled call. `1` disables bundling. |
| `ASVS_BUNDLE_MIN_SECTIONS` | `2` | Below this, fall back to single-section. |
| `ASVS_TINY_REPO_LOC_THRESHOLD` | `30000` | T12 discovery skip. |
| `ASVS_MULTI_COMPONENT_MODE` | `false` | Opt-in large-repo decomposition. |
| `ASVS_MAX_COMPONENT_CONCURRENCY` | `4` | Only meaningful in multi-component mode. |
| `ASVS_GITHUB_PUSH_CONCURRENCY` | `1` | See below. |

**`ASVS_GITHUB_PUSH_CONCURRENCY` defaults to 1 for a reason.** GitHub's contents
API serializes commits to a branch — each commit must reference the current
branch HEAD as its parent. When N commits race against the same branch, only one
wins; the rest get **409 Conflict**. The push agent retries on 409, but with high
concurrency the same races simply repeat across retries.

`1` (fully serialized) eliminates the races entirely. The cost is wall-clock:
each push is ~1-2s, so 70 pushes adds ~2 min to a run. That is acceptable for
the determinism. Higher values are technically possible — the push agent's
retry-on-409 absorbs some collisions — but **in practice anything above 2-3
starts losing pushes after retries.** If you need maximum throughput, switch to
a Git Trees API approach (one atomic commit for many files); that is a bigger
rewrite.

`asvs_consolidate`'s own `push_file` carries the same defence: up to 5 attempts
with exponential backoff plus jitter, treating both 409 and a 422 containing
`does not match` as retryable. Its two main pushes are **serialized rather than
gathered**, because pushing them in parallel had one losing to the other on the
branch HEAD race.

### Optional — every one of these has a working default

| Variable | Default | Notes |
|---|---|---|
| `ASVS_TOKEN_SAFETY_FACTOR` | `1.05` | **The knob if a prompt still overflows**: 1.15, then 1.25. Values below 1.0 are clamped to 1.0. |
| `ASVS_TOKEN_EXACT_PROVIDERS` | `anthropic,bedrock,bedrock-mythos,bedrock_mantle,openai,azure` | Comma-separated, case-insensitive. `llmao` deliberately absent. |
| `ASVS_SCORE_DEPLOYMENT` | `default` | The `DEP:` field. Only meaningful once you have more than one deployment. |
| `ASVS_SCORE_TTL` | `P180D` | The `TTL:` field, ISO-8601 duration. Every annotation carries `ASOF:` alongside, so staleness is computable. |
| `ASVS_SPEC_VERSION` | `5.0.0` | The `ASVS:` field in annotation records. Warns if it disagrees with the loaded data. |
| `ASVS_HEAVY_INPUT_FRACTION` | `0.40` | Clamped so input + `max_tokens` + 4k fits the window; over-asking is reduced with a log line. Set to `0.50` currently. |
| `ASVS_INVENTORY_WINDOW_FRACTION` | `0.15` | Set to `0.25` currently. |
| `ASVS_AUDIT_INVENTORY_TIER` | `MEDIUM` | Which tier runs the code-inventory pass. Set to `LIGHT` currently. |
| `ASVS_AUDIT_INVENTORY_REASONING` | unset (tier default) | `low`\|`medium`\|`high`\|`none`. Exists so inventory effort can be lowered **without** a global `ASVS_MEDIUM_REASONING=low` quietly degrading discover's scoping, bundle's file selection and consolidate's merge — all of which are judgment. Set to `low` currently. |
| `ASVS_BUNDLE_FILE_SELECTION` | `true` | `false` disables selection entirely. |
| `ASVS_BUNDLE_SELECT_MIN_FILES` | `6` | Floor on a usable selection. |
| `ASVS_BUNDLE_SELECT_ATTEMPTS` | `2` | Above 2 adds attempts identical to attempt 2. |
| `ASVS_BUNDLE_RECOVER_SECTIONS` | `true` | When a bundle's analysis has no heading for a section, one MEDIUM call (thinking off) copies what it says about that section under one before the split. `false` leaves such sections SECTION PARSE FAILED. |
| `ASVS_FILTER_EMPTY_PROFILE` | skip | With an empty security profile and no audit guidance the relevance filter skips triage and passes every report through. `run` triages anyway. |
| `ASVS_RECORD_INPUTS` | `true` | Save each sub-agent's input to `run-inputs:{output_directory}`, credentials redacted, for [rerunning part of a run](#rerunning-part-of-a-run). |
| `ASVS_BUNDLE_SELECT_REASONING` | `tier` | Reasoning for attempt 1: `tier` keeps MEDIUM's, or `none`\|`low`\|`medium`\|`high`. `none` on configs whose MEDIUM is `gemma4-26b`, where attempt 1 always came back empty. |
| `ASVS_CONSOLIDATE_MERGE_MAX_REPORTS` | `10` | Reports per merge call. The cache key embeds this value, so changing it correctly invalidates the consolidation cache instead of replaying stale merges. |
| `ASVS_CONSOLIDATE_MERGE_ATTEMPTS` | `2` | Exists because a gateway restart cost six sub-groups mid-run; this is the one place a plain retry is the right remedy, since the failure really is transient. |
| `ASVS_CONSOLIDATE_RENDER_ATTEMPTS` | `2` | An answer counts only if it contains every finding ID it was given; a deterministic backstop writes any omitted finding from structured data, so this is belt and braces. |
| `ASVS_CONSOLIDATE_EXTRACT_MAX_TOKENS` | empty = tier default | Set a number only if extraction output truncates. |
| `ASVS_DISCOVER_PREVIEW_LINES` | `30` | Lines of each file shown to the classifier. **The single biggest lever on discovery cost** — it multiplies across every file. Floor of 5. |
| `ASVS_DISCOVER_CLASSIFY_ALL` | `false` | `true` classifies every file including tests, docs and stubs. The default skips them. |
| `ASVS_DISCOVER_EXPAND` | `true` | Scope expansion master switch. `false` and nothing below matters. |
| `ASVS_DISCOVER_EXPAND_HUB_FRACTION` | `0.05` | |
| `ASVS_DISCOVER_EXPAND_HUB_MIN` | `20` | |
| `ASVS_DISCOVER_EXPAND_MAX_CANDIDATES` | `120` | Per domain. |
| `ASVS_DISCOVER_EXPAND_FALLBACK_TOP` | `15` | |
| `ASVS_DISCOVER_EXPAND_FACADE_MAX` | `80` | Facade-package modules offered. |
| `ASVS_DISCOVER_EXPAND_HOP2_MAX_DEGREE` | `8` | Narrow second hop. |
| `ASVS_DISCOVER_EXPAND_HOP2_MAX` | `40` | `0` disables the second hop. |
| `ASVS_DISCOVER_EXPAND_NAME_RECALL` | `true` | Offer remaining files by path. |
| `ASVS_DISCOVER_EXPAND_NAME_MAX` | `1500` | |
| `ASVS_DISCOVER_EXPAND_FEATURE_FLOOR` | `true` | Always keep a feature's other layers. |
| `ASVS_DISCOVER_EXPAND_FLOOR_MAX` | `30` | |
| `ASVS_DISCOVER_EXPAND_DOC_MAX` | `6` | Docs for documentation requirements; `0` disables. |
| `ASVS_REUSE_DISCOVERY` | off | `1`/`true`/`yes`/`on` enables. |
| `ASVS_KEEP_ANALYSIS_CACHE` | off | Same accepted values. |
| `ASVS_MEMORY` | off | `1`/`true`/`yes`/`on` copies what the run learns into Governor memory. See [Memory](#memory). |
| `ASVS_CENTRAL_CONTROLS` | `always` | Show shared access checks in every HEAVY prompt. `auto`: only for bundles over `ASVS_AUDIT_INVENTORY_AUTO_MAX_FILES` files. `off`. |
| `ASVS_CENTRAL_CONTROLS_TOKENS` | `7000` | The most tokens for them. |
| `ASVS_VERIFY_ABSENCE` | `always` | Check each finding against the source. `auto`, `off` as above. |
| `ASVS_VERIFY_TIER` | `HEAVY` | Or `MEDIUM`. |
| `ASVS_VERIFY_MIN_SEVERITY` | `low` | Findings below this aren't checked. |
| `ASVS_UNASSIGNED_SECTIONS` | `domain` | Where a requirement goes that discovery gave to no domain. `chapter`: a pass over the whole source. |
| `ASVS_AUDIT_INVENTORY_MODE` | `auto` | `static`: a code map built by a program. `llm`: an inventory written by a model. `auto`: static above `ASVS_AUDIT_INVENTORY_AUTO_MAX_FILES` files (150). |
| `ASVS_BUNDLE_SLICE` | `auto` | Read only the relevant parts of large files, when a bundle would need more than `ASVS_BUNDLE_SLICE_OVER_BATCHES` HEAVY calls (20). `always`, `off`. |
| `ASVS_BUNDLE_MAX_BATCHES` | `60` | The most HEAVY calls for one bundle. Files past it are listed as not read. |
| `ASVS_OTHER_FINDING_ORIGINS` | none | Comma-separated. Other scanners whose findings are in Governor's memory, by the first part of their origin (`<name>:finding:<repo>`). Decisions on those count too. |
| `ASVS_METRICS_ENDPOINTS` | unset | `HEAVY=http://host:port,MEDIUM=...,LIGHT=...`. Unset, timings are still recorded and only the GPU columns are absent; `_run_metrics.md` then says `Serving counters not collected: ASVS_METRICS_ENDPOINTS unset.` |

Anything commented out in the reference env file is **not inert config** — it is
the value the code will use. Changing a line from commented to live pins it,
which also means it stops following a future change to the default.

### One name no agent reads

`ASVS_IGNORE_LLM_SETTINGS` is read by Governor's `llm_service`, **not** by any
ASVS agent. It is the only `ASVS_`-prefixed name in the reference file that no
agent looks up. It still does something; just do not look for it in the agent
source.

---

## Agent reference

### `asvs_orchestrate`

The only entry point. Makes no LLM calls. See
[Inputs reference](#inputs-reference) for its full input table.

Derives, from `sourceRepo`:

| Derived | Shape |
|---|---|
| `code_namespace` | `files:{owner}/{repo}[/path]` |
| `reports_namespace` | `audit-reports:{output_directory}` |
| `output_directory` | `{base}/{segments-below-org}/{leaf}` |
| `source_id` | `{owner}/{repo}[/path] @ {short_sha}` — appended to every report commit message as `[source: …]` so history is greppable by source repo or commit |

### `asvs_download_repo`

Input is `inputText`, one item per line, parsed by shape:

| Line | Recognized by |
|---|---|
| `{owner}/{repo}[/path]` | contains `/`, first such line |
| token | starts `ghp_` or `github_pat_`, or `len > 30 and isalnum()` |
| `commit: {ref}` | literal prefix — **checked before the token heuristic** |
| `branch: {name}` | literal prefix |

`commit` wins over `branch`, which wins over the repo's default branch.

Uses GitHub's **tarball endpoint** — one HTTP call instead of N per-file
`contents/{path}` calls. That cut download from 7-15 min to 1-2 min on big repos
and reduced API quota use from N to ~2 calls per repo. Redirects to a CodeLoad
URL, so `follow_redirects` must be on. The tarball endpoint resolves any ref, so
a commit SHA works exactly as a branch name does.

Filters vendor dirs (`node_modules`, `vendor`, `third_party`, `third-party`,
`.git`) and generated-output dirs at any depth (`dist`, `build`, `out`, `.next`,
`.nuxt`, `.cache`, `.parcel-cache`, `.turbo`, `.svelte-kit`, `__snapshots__`,
`__generated__`, `__fixtures__`, `generated`, …), plus files over 1 MB and
binaries. Generated dirs have no audit value and bloat the file scope when
committed — which they sometimes are, by mistake or convention.

Writes to `files:{owner}/{repo}[/path]`. A short `set_many` is warned about:
`WARN: set_many saved {n}/{total} -- {k} keys failed and will be missing`.

### `asvs_security_profile`

Step 1.5. Synthesizes the project's security posture **once, early**, so
discover/bundle/audit can use it as context and the relevance filter reuses it as
the drop authority instead of building it dead-last where it could not inform
analysis.

Input is `inputText` as multiline `key: value`:

| Field | Required | Notes |
|---|---|---|
| `source_namespace` | yes | |
| `owner_repo` | no | Also `owner/repo`. Determines the output namespace. |
| `reports_namespace` | no | |
| `output_directory` | no | Falls back to `reports_namespace`'s suffix, then `owner_repo`. |
| `source_id` | no | Defaults to `owner_repo`, then `unknown`. |
| `pat` | no | Also `github_token`. |
| `security_model_url` | no | Also `securitymodelurl`, `security_profile_url`, `securityprofileurl`, `threat_model_url`. |

Outputs:

- `security_profile:{owner_repo}` → `profile.md` (the profile, including its
  `Security Profiling — Sources` section) and `profile.meta.json` (hash + source
  doc list)
- reports namespace → `_security_profile.md`

Returns `security_profile_namespace:` and `security_profile_sources:` lines,
which the orchestrator parses and threads onward.

Its doc discovery, `_doc_priority` tiers, `securityModelUrl` fetch, budget,
`PROFILE_PROMPT`, reduce-and-retry synthesis and Sources section are **lifted
verbatim** from `asvs_relevance_filter` so behaviour is identical — this agent
just runs it earlier and stores the result for reuse. The filter reads
`profile.md` first and only falls back to building it itself if that namespace is
empty (standalone invokes, or if this step was skipped).

Non-fatal throughout: a failure here lets the pipeline continue, and the filter
builds the profile itself as before.

### `asvs_fetch_issues_prs`

Snapshots a repo's issues and open PRs into `issues_prs:{repo}@{sha}`. **No LLM
call.**

Input is `inputText` as a JSON object:

| Field | Required | Default | Notes |
|---|---|---|---|
| `repo` | yes | | `owner/repo` |
| `sha` | yes | | The audit's `commit_hash` |
| `token` | yes | | GraphQL **requires** auth — no anonymous access |
| `pr_files_per_pr` | no | `100` | Changed files fetched per PR |
| `include_closed` | no | `true` | |
| `closed_months` | no | `12` | |
| `closed_max` | no | `400` | |

**Why pinned to a commit:** a PR or issue closing during a long run is a race,
not signal. Snapshotting at the same commit the code was downloaded at makes the
later comparison a comparison against a fixed point.

**Scale.** Built for Apache-scale repos — airflow and superset have 600+ open
issues *and* 600+ open PRs. Uses the **GraphQL** API, which returns PRs together
with their changed files in one paginated query (50/page), so a repo with 600 PRs
costs ~12 GraphQL calls instead of ~1,200 REST calls. Issues are fetched
100/page. **No coverage cap** on open items: every open issue and PR is
snapshotted with full file lists.

Rate limiting is handled by reading the GraphQL `rateLimit` block and pausing
until reset when the budget runs low (below 50 remaining), **rather than silently
truncating**. If the reset is more than 300s away it stops early and marks the
snapshot `complete: false`, and the note says
`WARNING: snapshot INCOMPLETE -- … Re-run to complete; matching will use what was captured.`

Closed issues carry `state_reason`: `COMPLETED` means fixed, `NOT_PLANNED` means
rejected. They are bounded by age and count because a repo's closed issues
outnumber its open ones many times over and most are irrelevant. When the cap
bites, the note says so — *"older ones were not fetched, so a non-match there is
not evidence of absence."*

Storage: key `issue-{number}` / `pr-{number}`, plus `__meta__` with
`{repo, sha, fetched_at, counts, closed_window_months, closed_truncated, complete}`.

### `asvs_discover`

Input:

| Field | Notes |
|---|---|
| `inputNamespace` | Comma-separated namespace list |
| `level` | Pre-filters ASVS sections. **Without this, discover classifies all ~345 sections even on an L1 run** (~130 sections), wasting a call and producing misleading "343/345 sections assigned" log lines |
| `security_profile_namespaces` | Security posture as context, not blinders. Also `security_profile_namespace` |

Output is JSON:

```json
{
  "repository": "...", "architecture_summary": "...",
  "framework": "...", "language": "...",
  "total_files": 0, "total_lines": 0,
  "passes": [ {"name","description","asvs_sections","files",
               "domain_context","estimated_lines"} ],
  "domain_groups": { "domain": ["1.1.1", ...] },
  "false_positive_guidance": [ ... ]
}
```

Also persisted to `discovery:{repo_name}` as `pass_config` and `architecture`.
An error returns `{"error": "..."}`, which the orchestrator surfaces as
`Discovery failed: ...`.

Steps 3 (security domains) and 4 (false-positive guidance) both depend only on
the Step 2 architecture output and are independent of each other, so they run in
parallel — ~1-2 minutes saved per repo. Discovery is only ~0.5% of pipeline
wall-clock; the bigger wins live in audit/bundle and the orchestrator.

### `asvs_audit`

Single-section audit. Input is `inputText` as JSON:

| Field | Notes |
|---|---|
| `namespaces` | List. Also `namespace` (single) |
| `asvs` | Section ID. Also `asvs_section` |
| `includeFiles` | File scope from the pass |
| `domainContext` | |
| `severityThreshold` | |
| `falsePositiveGuidance` | List |
| `security_profile_namespaces` | Also `security_profile_namespace` |

Returns a single-section markdown report. Routes to the inventory tier
(`ASVS_AUDIT_INVENTORY_TIER`), LIGHT for relevance scoring, HEAVY for deep
analysis, and `ASVS_AUDIT_SYNTHESIS_TIER` for the final synthesis. Warns if
given `asvs_sections` with more than one entry — that is `asvs_bundle`'s job.

### `asvs_bundle`

Multi-section audit — "audit with section bundling". Shares the `ASVS_AUDIT_*`
override variables with `asvs_audit`, because the two had byte-identical tier
definitions before the refactor and a single setting should keep them aligned.

Input is `inputText` as JSON, same as `asvs_audit` except `asvs_sections` (a
list) replaces `asvs`. A single `asvs` is accepted and promoted.

Returns a JSON envelope:

```json
{ "mode": "bundled",
  "bundle_status": "ok" | "no_relevant_code",
  "per_section": { "1.2.3": {"report": "...", "files_analyzed": 0, ...} } }
```

or an error envelope `{"error": "...", "bundle_status": "..."}`.

The orchestrator's `_parse_audit_output` decodes both and maps each section to a
status signal:

| Signal | Meaning | Counted as |
|---|---|---|
| `ok` | Real content — findings, or the auditor's own Pass/Fail/N/A judgment | success |
| `no_relevant_code` | The bundle determined nothing applies. **Legitimate N/A, not a failure.** Logged as `[N/A: no relevant code]` | success |
| `bundle_error` | An error envelope. The section's result is missing | **failure** |
| `missing_section` | `per_section` returned but this section's entry is absent or `None` | **failure** |
| `malformed_multi` | Raw markdown where a JSON envelope was expected for a multi-section chunk. First section keeps the markdown; the rest get error stubs | **failure** |
| `parse_failed` | The bundle could not find the section's heading in its analysis, even after its recovery call, and stored the raw analysis under a SECTION PARSE FAILED banner. Findings stand; there is no verdict | **failure** |

The audit summary lists every failed section by name (`FAILED <section> (<where>): <signal>`).

Two guardrails are worth knowing, because both closed silent-data-loss bugs:

- **The error-envelope check runs before the bundled-mode check.** The legacy
  path treated any non-bundled JSON as unparseable and fell through to the
  multi-section fallback, which **silently attributed the error JSON to the first
  section.**
- **A successful CouchDB write of an ERROR-status stub is not an audit success.**
  Sections whose signal is a failure shape go into `local_failures` even though
  the store itself succeeded, so the run summary reflects the real audit-phase
  outcome.

### `asvs_relevance_filter`

Runs between audit and consolidate. Input is `inputText` as multiline
`key: value`:

| Field | Notes |
|---|---|
| `owner_repo` | Also `repository` |
| `reports_namespace` | Where per-section reports live |
| `source_namespace` | The downloaded source |
| `output_directory` | |
| `source_id` | Defaults to `owner_repo` |
| `pat` | Also `token`, `github_token` |
| `private_repo` | **The orchestrator feeds `outputRepo` into this.** The key is still named `private_repo` internally |
| `audit_guidance_namespaces` | The `audit_guidance:*` namespaces in `supplementalData`; the rest of it is code |
| `security_profile_namespaces` | The Step 1.5 profile. Also `security_profile_namespace`. When present, the filter reads it instead of rebuilding |
| `security_model_url` | Plus the four aliases |
| `batch_max_chars` | Default `120000` |

Returns `outputText` plus a `filteredReportsNamespace` field. The orchestrator
uses that namespace for consolidation and **falls back to the raw
`audit-reports:*` namespace** when it is missing or the output starts `Error:` —
fail-soft end to end, so a filter failure makes the pipeline behave as if the
filter weren't installed.

Four phases:

1. **Project Security Profile** — discovers security-policy docs from three
   sources: the source namespace at any depth; the **repo root via the GitHub
   Contents API**; and explicit `audit_guidance:*` namespaces. The repo-root
   fetch is the multi-repo inheritance path: auditing a monorepo subdirectory
   like `apache/airflow/airflow-core`, the source namespace only contains files
   under `airflow-core/`, so the root `SECURITY.md` and `AGENTS.md` would be
   invisible without it. Cached by the SHA-256 of the input doc set and keyed on
   `owner_repo`, so the same profile is reused across module audits of one
   project.
2. **Per-chapter triage with confidence scoring** — groups per-section reports by
   ASVS chapter and batches each chapter into one call. Returns KEEP / DOWNGRADE
   / DROP per finding, plus a confidence in `{high, medium, low}` on each drop.
   High-confidence drops are filtered silently; medium and low go to
   `_review_queue.md`.
3. **Write artifacts** — filtered reports to `audit-reports-filtered:{…}`, plus
   the four `_*.md` files.
4. **Push artifacts** — when `private_repo` + `pat` are supplied, the four
   `_*.md` go to `{private_repo}/{output_directory}/`. **Filtered per-section
   reports stay in CouchDB only.**


### `asvs_consolidate`

Input:

| Key | Source | Notes |
|---|---|---|
| `inputText` | multiline `key: value` | `repo`, `pat`, `directories`, `output`, `sections`, `source`, `reports_namespace`, `branch` |
| `domainGroups` | JSON string | From discovery |
| `level` | string, default `L3` | |
| `severityThreshold` | string | |

`inputText` keys accept aliases: `repo` also `owner/repo`/`repository`/
`owner_repo`; `pat` also `token`/`github_token`/`personal_access_token`;
`directories` also `dirs`/`paths`/`directory`/`dir`/`path`.

`directories` was historically a list of GitHub paths. Now per-section reports
live in CouchDB, so the trailing segment of each (the pass name) becomes a **key
prefix** within `reports_namespace`.

`sections` is the flat list of every section ID audited in this run, so
consolidate can filter out stale reports from prior runs sharing the output
directories.

Pushes `consolidated.md`, `issues.md` and `_cvss_annotations.md`, then mirrors
them into the consolidation namespace so downstream steps can read them without
round-tripping through the GitHub contents API — which is eventually consistent,
and reading those files straight back broke a downstream fetch on one run.

Persists structured findings to `consolidated_findings:{reports_namespace}` under
key `findings`. That is the **authoritative** finding count: the orchestrator
prefers it for `metadata.yml`'s `findings_total` and only falls back to parsing
consolidate's stdout.

The top-level exception wrapper returns `outputText` starting `Error:`. The
orchestrator treats that as a failure even though the call did not throw —
otherwise a broken consolidation would be marked a success and the run would
proceed to steps that then 404 on the missing files.

### `asvs_compare_open_issues_prs`

Input is `inputText` as JSON:

| Field | Required | Default |
|---|---|---|
| `repo` | yes | |
| `sha` | yes | Selects `issues_prs:{repo}@{sha}` |
| `reports_namespace` | yes | |
| `consolidated_key` | no | `consolidated.md` |
| `max_candidates_per_finding` | no | `5` |
| `extra_repos` | no | `[{"repo": "...", "sha": "..."}]` — dependency trackers |

**Two-stage matching keeps cost bounded — never all-pairs LLM:**

1. **Deterministic pre-filter** per finding → a few candidates. Signals,
   strongest first: file-path overlap (finding files vs PR `changed_files`), CWE
   match, keyword overlap on titles. Only findings with ≥1 candidate go to
   stage 2.
2. **MEDIUM-tier adjudication** on that one finding's candidates: does this issue
   TRACK / this PR ADDRESS the finding, or is it merely in the same area? Returns
   `TRACKS` / `ADDRESSES` / `RELATED` per candidate with a confidence and a
   reason.

A `TRACKS`/`ADDRESSES` verdict on a **closed** issue is re-routed by
`state_reason`: `NOT_PLANNED` → rejected, anything else → fixed.

Finding sources prefer the **structured JSON** consolidate persists (clean, with
real `affected_files`, CWE and severity) and fall back to parsing
`consolidated.md` only when that namespace is absent — reports generated before
consolidate started persisting.

Returns `{repo, sha, snapshot, snapshots, summary, annotations, report_md}`. The
**orchestrator** pushes `report_md` as `issues_cross_reference.md`; the agent
does not push. Summary counts are `findings`, `tracked`, `addressed`,
`unaddressed`, `fixed`, `rejected`, `open_issues`, `closed_issues`, `open_prs`.

Returns `{"error": ...}` when no snapshot is found —
*"was asvs_fetch_issues_prs run for this commit?"*

### `asvs_load_data`

Populates the `asvs` data-store namespace from the OWASP ASVS specification:
`asvs:requirements:{id}` (carrying `level`, `section_id`, `chapter_id`),
`asvs:sections:{id}` and `asvs:chapters:{id}`. Every other agent treats this
namespace as authoritative — `asvs_orchestrate` filters section IDs against it
and `asvs_consolidate` reads chapter and section names from it rather than from
a model's training data. Run it before the first audit, and again when moving to
a new ASVS spec version (see `ASVS_SPEC_VERSION`).

### `asvs_push_github`

Commits one file to a GitHub repo via the contents API, retrying on 409
Conflict. All report pushes that do not go through `asvs_consolidate`'s own
`push_file` go through this agent.

Note that `asvs_orchestrate` calls it with **two different input shapes**:

- `issues_cross_reference.md` — `inputText` as JSON
  (`{token, repo, directory, fileName}`) plus `fileContents` and
  `commitMessage`.
- `metadata.yml` and `_run_metrics.md` — `inputText` as multiline `key: value`
  (`repo:`, `token:`, `directory:`, `filename:`, `source:`) plus `fileContents`.


### Multi-component mode


Opt-in via `ASVS_MULTI_COMPONENT_MODE=true`. When false (the default) the
orchestrator runs exactly as documented above. When true, after download it
detects components via `asvs_components`, materializes each into a sub-namespace,
runs the per-component pipeline up to `ASVS_MAX_COMPONENT_CONCURRENCY` at a
time, then aggregates via `asvs_aggregate`.

Two structural notes from the code:

- **The job runner is an agent, not a module.** Governor has no importable
  modules, so `asvs_job_runner` owns the persistent job-state table and answers
  `init` / `claim` / `complete` / `fail` / `summary`. The execution closures
  cannot cross an agent-call boundary, so the concurrency loop lives in the
  orchestrator: it holds the semaphore, runs each component's pipeline, and calls
  the job-runner agent to decide whether to run or skip and to record outcomes.
- **Deadlock-safe by construction.** The backoff sleep happens *outside* the
  semaphore, so a backing-off job never holds a slot, and there is no recursion.

`_materialize_subnamespace` computes nested roots from the **full** manifest so a
parent component does not absorb a child's files, and is idempotent (it skips an
already-populated sub-namespace, for resume).

---

## QA and remediation

The pipeline's own quality checks run at the end of `asvs_consolidate` and print
to the run log. Read them before publishing anything.

```
=== Quality Checks ===
Finding sections: 95 (expected: 96)
  missing from the report body: FINDING-037
Issues: 88 (expected: 88)
Scope artifacts: 2 finding(s) report a file as not provided -- FINDING-012, FINDING-037
  (the file was in the audit but not in that analysis pass; the
   requirement is unverified, not failed)
Code-fence damage: none
Partial-coverage sections: 0
Pipeline-failure sections: 0
Parse-failed sections (no verdict): 0
Not-determined sections: 0
Extraction failures: 0
Decisions: Attend 4, Track 2, Track* 90  (PRV:L/VFY:U on every finding: model-generated, unverified)
```

| Check | What to do |
|---|---|
| **Finding sections ≠ expected** | The named findings never made it into the report body. Earlier versions printed only "95 (expected 96)" and left a reader to diff the tables by hand; the IDs are now named. |
| **Scope artifacts** | A finding reports a file as *missing from the audit* rather than missing from the codebase. The requirement is **unverified, not failed**, and the path is often invented — one run cited `app/admin.py`, which does not exist (the module is `app/admin/__init__.py`). **Re-run the section rather than filing a bug against working code.** These get `CNF:L`. |
| **Code-fence damage** | A proof-of-concept block is missing its opening ```; the findings after it are unreadable until it is closed. Fix by hand or re-run. Do not try to repair programmatically — see above. |
| **Partial-coverage sections** | The section was audited but not all of its files were read. **Findings stand; "no findings" does not.** Re-run these before treating them as audited. Check the run log for which batch was lost and why. |
| **Pipeline-failure sections** | `*** RUN SHOULD NOT BE PUBLISHED WITHOUT REVIEW ***`. Sections came through as stubs with no audit content. Grouped by marker so the failure shape is visible at a glance rather than N individual lines. The silent version of this bug once produced a report where V10 (OAuth) was **entirely empty** because every section came through as a stub. |
| **Parse-failed / Not-determined sections** | Every audited section has a row in the compliance table. A section whose bundle never headed it, or whose findings could not be extracted, reads **Not determined** with the reason, and is listed under *Sections Without a Verdict* or *Reports Not Included* in the report. Its findings, where there are any, stand. Re-run it (below) before treating it as audited. Extractions that fail are retried in three rounds, 30 s, 2 min and 5 min apart, so a model that is briefly unavailable doesn't cost the sections. If more than half of the reports are still unread after that, consolidation stops with an error and publishes nothing: rerun it (`rerunAgent: asvs_consolidate`) once the model is back. |
| **Review queue** | `_review_queue.md` holds every medium- and low-confidence drop. Nothing in it was removed for a reason anyone has checked. |
| **`metadata.yml`** | Ships with `sanity_check: PENDING`, `sanity_checked_by: UNSET`, `sanity_check_date: UNSET`. Update them when a person has actually read the report. |

### Rerunning part of a run

The orchestrator saves each sub-agent call's input to
`run-inputs:{output_directory}` (`<seq>-<agent>[-<first section>].json`, as
`{"agent", "input"}`, credentials as `<REDACTED>`).

A step is rerun **through the orchestrator**, not by running its agent
directly: the pipeline's config is env on `asvs_orchestrate`, and an agent run
on its own has none and fails at startup. Add these optional fields to
`asvs_orchestrate`'s input schema once:

| Input | Notes |
|---|---|
| `rerunAgent` | The agent to run, e.g. `asvs_consolidate`. When set, nothing else runs. |
| `rerunInput` | Its input as JSON: a `run-inputs` record pasted whole, or its `input` object. Put the tokens back first; a leftover `<REDACTED>` is refused. |
| `rerunStoreNamespaces` | `asvs_bundle` / `asvs_audit` only. Comma-separated namespaces to write the returned per-section reports into, normally the run's `audit-reports:` and `audit-reports-filtered:` namespaces. |
| `rerunPass` | The pass name the reports are keyed under (`<pass>/<section>.md`). Required with `rerunStoreNamespaces`. |
| `rerunOnlySections` | Comma-separated: write only these. A section that fails again is never written over its old report. |

- **One bundle** (sections that failed to split): `rerunAgent: asvs_bundle`
  with that bundle's record, storing into both report namespaces. With
  `ASVS_KEEP_ANALYSIS_CACHE` on, HEAVY batches whose file set is unchanged come
  from cache. Then rerun consolidation.
- **Consolidation** (after fixing a report, or an extraction fix):
  `rerunAgent: asvs_consolidate` with its record. Extraction is cached by
  report content, so only changed reports are extracted again, and only the
  merge groups they fall in are merged again. It republishes `consolidated.md`,
  `issues.md` and `_cvss_annotations.md`; `metadata.yml`, the issue
  cross-reference and patches are not redone.
- **Everything, cheaply**: start the orchestrator again on the same `commit`
  with `ASVS_REUSE_DISCOVERY` and `ASVS_KEEP_ANALYSIS_CACHE` on. Nothing is
  re-audited, but every bundle consolidates again, so expect hours, not minutes.

**No finding in any published report has been verified by a person.** Every
finding carries `PRV:L` / `VFY:U`, `consolidated.md` says so in its Review Status
section, and `issues.md` says so again in the private-disclosure banner when the
project requires private reporting. Treat a finding as a lead to check, not as a
defect that has been established.

---

## Code conventions

### Helpers must live inside `run()`

Governor recompiles `run()` in a fresh namespace at invocation time, so
**module-level `def`s do not survive**. Every helper — `_env_str`, `_load_tiers`,
`_make_tier`, `est_tokens`, `_annotate`, `push_file`, all of them — is nested
inside `run()`.

In the orchestrator there is a second reason: helpers must close over the
Governor-injected globals (`data_store`, `gofannon_client`) that are not
available at module scope in this runtime.

This is not style. A module-level helper will raise `NameError` at invocation,
not at import.

### Deterministic data beats LLM tail prompts

If the pipeline already holds the data, render it. Do not ask a model to restate
it. See [the four hallucination classes](#deterministic-data-beats-llm-tail-prompts)
this rule was written against.

### Config lives in env, not in code

No fallback defaults for tier config. A missing variable fails at startup with
the complete list of what is unset, rather than running on a silent default that
nobody chose. Optional knobs may have code defaults; the tier config may not.

### A retry only earns its latency if it changes something

A second identical request cannot fix a deterministic failure. `asvs_bundle`'s
file-selection retry turns thinking **off** on attempt 2 because the failure mode
is an exhausted thinking budget. An earlier plain retry bought nothing across 42
failed bundles.

### Name the thing in the log

Counts without identities cost hours. The batch log names its files; the quality
checks name the missing findings; the scope-artifact check names the findings;
the stale-guidance rejection names the namespace *and* the remedy. When a check
caps its list (at 8, 10 or 20), the count above it gives the full picture.

### Surface the failure, never swallow it

Instrumentation is wrapped so it can never fail a run or change its behaviour.
Everything else fails loudly: a `str(e)` that stringifies to empty gets its type
name and a full traceback, because some httpx errors stringify to nothing and
"Consolidation FAILED: " with no message is not diagnosable.

### Bulk over per-key

`get_all()` instead of `list_keys()` + N gets. `set_many` / `delete_many` /
`clear()` instead of per-key loops. The ASVS namespace load went from ~346 HTTP
calls to one; cache wipes went from thousands of sequential CouchDB calls to one
bulk delete per namespace. These are sync calls on the agent thread's loop, so
the per-key shape blocks the worker.

---

## Troubleshooting

### `MISSING REQUIRED ENVIRONMENT VARIABLES (n):`

An agent started without its tier config. The error lists **every** unset name,
sorted. Set them as `env_vars` on the orchestrator (downstream agents inherit),
or on that agent directly if you are invoking it standalone. There are no
defaults by design.

### All three tiers log identical params

```
Resolved model tiers (from env; inherited by all downstream agents):
  HEAVY  llmao/qwen3.8-27b max_tokens=32000 reasoning=medium temperature=1.0 timeout=2700s concurrency=3
  MEDIUM llmao/gemma4-26b max_tokens=16000 ...
  LIGHT  llmao/qwen3-8b max_tokens=8192 ...
```

If these lines show identical params across tiers on a config whose tiers should
differ, **suspect Governor's run-time LLM settings** (`dependencies.py:277`):
they override `max_tokens` / `temperature` / `reasoning_effort` per
`"provider/model"`, so on a single-model config one override flattens all three
tiers. **Leave LLM settings unset.**

### `your prompt contains at least N input tokens, for a total of at least M`

vLLM refused the prompt. The pipeline measured in the wrong units — see
[Token accounting](#token-accounting). Raise `ASVS_TOKEN_SAFETY_FACTOR` to 1.15,
then 1.25. If HEAVY outputs are coming back *truncated* rather than refused, the
answer is fewer or smaller batches, not a bigger `max_tokens` ceiling: output
shares the window with input and there is no bigger window available.

### `ASVS_HEAVY_INPUT_FRACTION 0.70 exceeds what the window allows with max_tokens=32000; using 0.63`

Expected and harmless. The fraction is clamped so input + output + a 4k margin
still fit. Lower `max_tokens` if you genuinely need more input room.

### `[bundle X] file selection attempt 1 failed (no usable answer)`

The MEDIUM model returned an **empty completion** — thinking consumed its whole
`max_tokens` budget on a large prompt. Attempt 2 automatically retries with
thinking off. The reply head is logged on the next line so you can tell an empty
completion from a parse failure from a path-shape mismatch.

If it keeps happening: raise `ASVS_MEDIUM_MAX_TOKENS`, or set
`ASVS_BUNDLE_FILE_SELECTION=false` to skip selection at the cost of every bundle
reading its whole domain.

### `[bundle X] file selection matched 3 of 40 named file(s) (min 6); using all 112`

The model named paths that do not resolve in scope. Not a failure — recall over
cost. The preceding line names the first three unmatched paths. Commonly a
crate-prefix or monorepo-prefix mismatch.

### `[bundle X] Heavy batch 3/8: ... over the 77600 ceiling with the prefix alone at 81000; re-sending without the inventory`

The **prefix** overflowed, not the files, so splitting cannot help. Step 3 of the
fit ladder. Lower `ASVS_INVENTORY_WINDOW_FRACTION`, or narrow discovery's scope.

### `[bundle X] Heavy batch 3b: WARN foo.rs truncated to 48000 of 190000 chars to fit`

Step 4 of the ladder: real loss of coverage. A file big enough to need this is
exactly the kind that hides things. Consider auditing it as its own pass.

### `[bundle X] WARNING: 2/8 Heavy batches FAILED (likely timeout); section coverage is PARTIAL`

Every section in that bundle gets an `ANALYSIS INCOMPLETE` banner, and
`consolidated.md` gets a `Sections With Partial Coverage` block. **Findings
stand; "no findings" does not.** Raise `ASVS_HEAVY_TIMEOUT`, or lower
`ASVS_HEAVY_CONCURRENCY` and `ASVS_PASS_CONCURRENCY` so the box is not queueing.

### `[bundle X] ALL HEAVY BATCHES FAILED`

The bundle produced nothing. Sections come through as error stubs and
`asvs_consolidate` reports them as pipeline-failure sections. Do not publish.

### `[WARN] bundle returned error envelope (status=...)`

The bundle agent returned `{"error": ...}`. Every section in the chunk gets an
ERROR stub and is counted as a **failure**, not an N/A. The run summary reflects
it.

### `[WARN] bundle returned non-JSON output but multiple sections (6) were expected; first section keeps the output, others marked ERROR`

A malformed response. Signal `malformed_multi`. The first section keeps the
markdown; the rest get stubs pointing at it. All six count as failures.

### `[pass] 1.2.3: stored as ERROR stub (signal=missing_section) — counted as failure`

The bundle completed but this section's slot in `per_section` was empty — usually
the analysis did not return a recognizable section header for the requirement.

### `[pass] 1.2.3: stored [N/A: no relevant code]`

**Not a failure.** The bundle determined nothing in scope applies to this
requirement. Annotated in the log so an operator skimming can tell a deliberate
N/A from an affirmative audit.

### `WARNING: dropping N unknown section ID(s) not in ASVS data store: [...]`

Stale or hallucinated section IDs reached the level filter — from a
manually-edited domain config, a restored cache, or a discovery output that
slipped its own validation. Check whether `asvs_load_data` has been run for the
spec version you expect.

### `WARNING: N L3 control(s) still uncovered after the unassigned-section step: [...]`

The step before this is supposed to guarantee full coverage. This firing
means `asvs_level_cache` itself is incomplete — which would otherwise silently
reduce coverage. Look for the companion line
`WARNING: skipped N empty + M malformed-level entries`.

### `Repo is small (12000 LOC) but section count is high (343 sections at level L3); running discovery to produce domain groups for consolidation`

T12 correctly declined to skip discovery. Without domain groups, L3 falls back to
a single 345-section bucket and consolidation dies on the context window.

### `ASVS_REUSE_DISCOVERY: commit unresolved; running discover`

Reuse keys on a resolved commit, never `latest`. Pass a `commit` input. The same
applies more loosely to `ASVS_KEEP_ANALYSIS_CACHE` — the orchestrator warns
`(WARNING: no commit input; reuse keys on the resolved HEAD and will miss when
the branch moves)`.

### `WARNING: issue/PR snapshot failed for owner/repo: token is required`

The GitHub **GraphQL** API has no anonymous access. Pass `sourceToken`. Without
it the cross-reference is skipped; the audit itself continues.

### `Cross-reference skipped: no issue/PR snapshot found for owner/repo@abc1234`

The snapshot step did not run or did not persist for this commit. It runs
**before** discovery and is best-effort, so check the earlier log for its
warning.

### `WARNING: snapshot INCOMPLETE -- stopped early: rate budget low and reset is 1800s away`

GitHub rate limit. The snapshot holds what was captured and matching uses that,
so a non-match is **not** evidence of absence. Re-run to complete.

### `[filter] WARN: rejected N guidance namespace(s) whose project does not match repo owner/name`

Stale `supplementalData`. This guard exists because airflow's guidance once
reached a log4net audit and dropped legitimate findings. The per-namespace lines
name the remedy.

### `Filter did not return a usable namespace; falling back to audit-reports:...`

Fail-soft: consolidation proceeds against unfiltered reports. The pipeline
behaves as if the filter weren't installed. Check the filter's own output above
for why.

### `Consolidation FAILED: ...`

Either the call threw, or `outputText` started `Error:`. Both are treated as
failures, specifically so a broken consolidation is not marked a success — which
would send the run on to steps that then 404 on the missing files. The log
carries the exception type and a full traceback.

### `ERROR: path (409): ... is at X but expected Y`

Branch HEAD race on the GitHub contents API. `push_file` retries five times with
exponential backoff and jitter, and `ASVS_GITHUB_PUSH_CONCURRENCY=1` serializes
the per-section pushes. If you raised that above 1, lower it back —
[see above](#required--orchestrator-knobs).

### `WARN: ASVS_SPEC_VERSION=5.0.0 but the data ...`

The declared spec version disagrees with the loaded `asvs` namespace. The
annotation records' `ASVS:` field will be wrong. Re-run `asvs_load_data` or fix
`ASVS_SPEC_VERSION`.

### `Serving counters not collected: ASVS_METRICS_ENDPOINTS unset.`

Expected when the variable is unset — `_run_metrics.md` still carries per-step
timings, just not the GPU columns. Set it to get each step's
`num_requests_running` / `num_requests_waiting`, which is the difference between
guessing at a stall and reading it.

### A run looks stalled

Expect queueing rather than failure. `ASVS_PASS_CONCURRENCY` **multiplies** with
every per-tier concurrency, and the fleet sees the sum — at `PASS=4` and the
current tier values (HEAVY 3, MEDIUM 3, LIGHT 4) that is 12 requests at the 27B,
12 at Gemma and 16 at the 8B, before anything else on those hosts is counted.
Gemma queues around 4 (BF16 on Ampere: no FP8 weights and no FP8 KV cache, so
half the cache of a smaller card and a slower attention path) and the 8B has the
smallest KV cache in the fleet. Watch `num_requests_waiting` rather than assuming
a bug:

```
curl -sS http://HOST:PORT/metrics | grep num_requests_waiting
```

Note also that vLLM **does not degrade under memory pressure — it dies**, and
nothing brings it back. The 8B's box OOM'd and killed its engine outright when
its scheduler batch budget was set too high. Raise concurrency only after a full
pass has run cleanly.

### Counters look wrong in `_run_metrics.md`

Counters are **server-wide** and include any other traffic on those hosts. A
serving restart resets them; the metrics code drops any negative delta, because
a delta spanning a restart means nothing.