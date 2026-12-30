# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# asvs_orchestrate
#
# The single entry point for the ASVS audit pipeline. Orchestrates:
#   asvs_download_repo  →  asvs_discover  →  asvs_audit / asvs_bundle  →
#   asvs_push_github (×N)  →  asvs_consolidate  →  cross-reference  →
#   asvs_propose_patches (Step 4.5, ASVS_PROPOSE_PATCHES, default on)  →  publish
#
# Major improvements over the unoptimized baseline:
#   T1 — Sections within each pass dispatch in parallel via asyncio.gather
#         with a configurable PASS_CONCURRENCY semaphore. The original ran
#         sections strictly sequentially (await in for-loop). This is the
#         single biggest win: 70%+ reduction on its own.
#   T4 — Bundled-mode dispatch: when a discovery pass has multiple ASVS
#         sections sharing the same file scope, they're sent in a single
#         multi-section call to asvs_bundle and the response is split back
#         out per-section before pushing to GitHub.
#   T12 — Skip discovery entirely for tiny repos (<30k LOC). Use a single
#         "all" pass with no domain partition.
#
# Concurrency knobs (env vars, with sensible defaults):
#   PASS_CONCURRENCY (default 4) — number of audit passes/sections in flight
#   BUNDLE_MAX_SECTIONS (default 6) — max sections per Opus call
#   BUNDLE_MIN_SECTIONS (default 2) — fall back to single-section below this
#   TINY_REPO_LOC_THRESHOLD (default 30000) — skip discovery under this
#
# Backward compat: behavior with bundling disabled (BUNDLE_MAX_SECTIONS=1)
# matches the original orchestrator section-by-section.

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx

async def run(input_dict, tools):
    mcpc = { url : RemoteMCPClient(remote_url = url) for url in tools.keys() }
    http_client = httpx.AsyncClient()
    try:
        # Inside run(), like the other helpers: Governor's exec namespace
        # doesn't reliably keep module-level bindings at call time.
        async def _output_repo_problem(client, repo, token):
            """Why reports could not be pushed to ``repo`` with ``token``, or None.

            Asked before the audit: a run told to push to a repository that doesn't
            exist (a typo: apache/tooling-runbook) or that the token can't write
            found out at push time, five hours in, and published nothing.
            """
            if not repo:
                return None
            if not token:
                return f"outputRepo is {repo} but there is no outputToken to push with"
            headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                       "Authorization": f"Bearer {token}"}
            try:
                resp = await client.get(f"https://api.github.com/repos/{repo}", headers=headers)
            except Exception as e:
                return f"could not reach GitHub to check outputRepo {repo}: {type(e).__name__}: {e}"
            if resp.status_code == 404:
                return (f"outputRepo {repo} does not exist, or the token cannot see it "
                        f"(check the name: a typo here only shows at push time)")
            if resp.status_code in (301, 302, 307, 308):
                return (f"outputRepo {repo} has moved (HTTP {resp.status_code}): use its new name, "
                        f"which the pushes need")
            if resp.status_code in (401, 403):
                return f"the token was refused reading outputRepo {repo} (HTTP {resp.status_code})"
            if resp.status_code != 200:
                return f"checking outputRepo {repo} failed: HTTP {resp.status_code}"
            perms = (resp.json() or {}).get("permissions") or {}
            if perms and not (perms.get("push") or perms.get("maintain") or perms.get("admin")):
                return f"the token can read outputRepo {repo} but not push to it"
            return None

        def _estimate_loc_from_namespace(namespace):
            """T12: Estimate LOC by sampling a few files from the data store."""
            try:
                ns = data_store.use_namespace(namespace)
                keys = ns.list_keys()
                if not keys:
                    return 0
                total_lines = 0
                sample_size = min(100, len(keys))
                sampled = keys[:sample_size]
                for k in sampled:
                    try:
                        content = ns.get(k) or ""
                        if isinstance(content, str):
                            total_lines += content.count("\n")
                    except Exception:
                        continue
                if sample_size < len(keys):
                    total_lines = int(total_lines * len(keys) / sample_size)
                return total_lines
            except Exception as e:
                print(f"    LOC estimate failed: {e}", flush=True)
                return 100_000  # default to "not tiny" on failure

        def _parse_audit_output(audit_output_text, section_chunk):
            """Decode either a bundled JSON envelope or a single-section markdown report.

            Returns dict: {section_id: (report_markdown, status_signal)}.

            status_signal is one of:
              - "ok"            => section has real content (findings or
                                   the auditor's own Pass/Fail/N/A judgment)
              - "no_relevant_code" => bundle determined nothing applies (the
                                   asvs_bundle.py "no Heavy batches needed"
                                   path); legitimate N/A, NOT a failure
              - "bundle_error"  => bundle emitted an error envelope. The
                                   section's result is missing and the run
                                   must not be published without manual review.
              - "missing_section" => bundle returned `per_section` with this
                                   section's entry absent or None. Partial
                                   bundle failure; flag for review.
              - "malformed_multi" => bundle was expected to return a JSON
                                   envelope for a multi-section chunk but
                                   returned raw markdown. Treat as a partial
                                   failure: first section gets the markdown,
                                   the rest get error stubs.
              - "parse_failed" => the bundle could not find this section's
                                   heading in its analysis, even after its
                                   recovery call, and stored the raw analysis
                                   under a SECTION PARSE FAILED banner. The
                                   section has no verdict; flag for review.
            """
            import json

            # ---- Bundled JSON envelope path ----
            stripped = audit_output_text.strip()
            if stripped.startswith("{"):
                try:
                    envelope = json.loads(audit_output_text)
                except json.JSONDecodeError:
                    envelope = None

                if envelope is not None:
                    # GUARDRAIL: explicit error envelope check BEFORE the
                    # bundled-mode check. The legacy code path treated any
                    # non-bundled JSON as "unparseable" and fell through to
                    # the multi-section fallback, which silently attributed
                    # the error JSON to the first section. Detect the error
                    # shape explicitly and emit per-section ERROR stubs so
                    # downstream can fail the quality check.
                    err_msg = envelope.get("error")
                    if err_msg:
                        bundle_status = envelope.get("bundle_status", "bundle_error")
                        print(
                            f"  [WARN] bundle returned error envelope "
                            f"(status={bundle_status}): {err_msg}",
                            flush=True,
                        )
                        out = {}
                        for sid in section_chunk:
                            out[sid] = (
                                (
                                    f"# ASVS {sid}\n\n"
                                    f"**Status:** ERROR\n\n"
                                    f"**Reason:** Bundle audit agent returned an "
                                    f"error envelope. This section's per-section "
                                    f"report is missing.\n\n"
                                    f"**Bundle status:** `{bundle_status}`\n\n"
                                    f"**Error:** {err_msg}\n\n"
                                    f"_The consolidated report should not be "
                                    f"published until this section is re-audited "
                                    f"or this status is reviewed._\n"
                                ),
                                "bundle_error",
                            )
                        return out

                    if envelope.get("mode") == "bundled":
                        per_section = envelope.get("per_section", {})
                        bundle_status = envelope.get("bundle_status", "ok")
                        out = {}
                        for sid in section_chunk:
                            entry = per_section.get(sid)
                            if entry is None:
                                out[sid] = (
                                    (
                                        f"# ASVS {sid}\n\n"
                                        f"**Status:** ERROR\n\n"
                                        f"**Reason:** Bundle audit produced no "
                                        f"output for this section. The bundle "
                                        f"completed but this section's slot in "
                                        f"the per_section map was empty. This "
                                        f"may indicate the analysis didn't "
                                        f"return a recognizable section header "
                                        f"for this requirement.\n"
                                    ),
                                    "missing_section",
                                )
                            else:
                                section_signal = (
                                    "no_relevant_code"
                                    if bundle_status == "no_relevant_code"
                                    else "ok"
                                )
                                # A parse-failed section was stored with its
                                # raw analysis and counted as a success, so
                                # the 2026-11-07 run said "345 succeeded, 0
                                # failed" over two sections with no verdict.
                                if "SECTION PARSE FAILED — DO NOT READ AS CLEAN" in (entry.get("report", "") or ""):
                                    section_signal = "parse_failed"
                                out[sid] = (entry.get("report", ""), section_signal)
                        return out

            # ---- Fallback: single-section markdown report ----
            if len(section_chunk) == 1:
                return {section_chunk[0]: (audit_output_text, "ok")}

            # ---- Fallback: multiple sections expected but no JSON envelope ----
            # This is a malformed response. Attribute markdown to first section
            # and emit ERROR stubs for the rest so the loss is surfaced rather
            # than silently treated as "did not return per-section output" and
            # then read as N/A by the consolidator.
            print(
                f"  [WARN] bundle returned non-JSON output but multiple sections "
                f"({len(section_chunk)}) were expected; first section keeps the "
                f"output, others marked ERROR",
                flush=True,
            )
            out = {section_chunk[0]: (audit_output_text, "malformed_multi")}
            for sid in section_chunk[1:]:
                out[sid] = (
                    (
                        f"# ASVS {sid}\n\n"
                        f"**Status:** ERROR\n\n"
                        f"**Reason:** Audit agent did not return a parseable "
                        f"per-section envelope for this multi-section bundle. "
                        f"See ASVS {section_chunk[0]} for the bundle's raw "
                        f"output.\n"
                    ),
                    "malformed_multi",
                )
            return out

        import os
        import json
        import re
        import base64

        # =============================================================
        # Concurrency / bundling configuration
        # =============================================================
        # =============================================================
        # Tier configuration (env-driven; NO fallback defaults)
        # =============================================================
        # Nested in run() by necessity: Governor recompiles run() in a fresh
        # namespace at invocation time, so module-level defs do not survive.
        #
        # Set these as env_vars on the ORCHESTRATOR agent in the Governor UI;
        # this agent inherits them via the call chain (env_overlay layering in
        # services/environ_proxy.py). Precedence: this agent's own env_vars >
        # caller's > real process environ. Reference values live in
        # agents/env/asvs_orchestrate.env and
        # examples/bedrock.env.
        _OMIT = ("none", "off", "")
        _missing = []

        def _env_str(name):
            raw = os.environ.get(name)
            if raw is None or raw.strip() == "":
                _missing.append(name)
                return None
            return raw.strip()

        def _env_int(name):
            raw = _env_str(name)
            if raw is None:
                return None
            try:
                return int(raw)
            except ValueError:
                raise RuntimeError(f"{name}={raw!r} is not an integer")

        def _env_flag(name):
            """Optional on/off variable: True, False, or None when unset
            (None leaves it to gofannon's model config)."""
            raw = (os.environ.get(name) or "").strip().lower()
            if raw in ("1", "true", "yes", "on"):
                return True
            if raw in ("0", "false", "no", "off"):
                return False
            return None

        def _stream_kw(t):
            """stream= for call_llm, only when this tier sets it, so an
            unset variable sends nothing a gofannon without stream support
            would reject."""
            flag = t.get("stream")
            return {} if flag is None else {"stream": flag}

        # --- Memory (ISSUE-033) ----------------------------------------
        # ASVS_MEMORY=true: the agents this one calls copy what the run learns
        # into Governor memory as well as the data store. Checked below, once
        # the repo is known.
        _MEMORY_FLAG = (os.environ.get("ASVS_MEMORY") or "").strip().lower() in (
            "1", "true", "yes", "on")

        # --- Eval holdout (Touchstone) ------------------------------------
        # A person can tick "Hold out from scans (eval)" on a decision in
        # Triage (decision.holdout). A held-out decision stays a normal
        # decision everywhere except the guidance: it is left out of the
        # "already decided" list and the digest, so Touchstone can measure
        # whether guidance generalizes to decisions the audit was not shown.
        # It counts as shown once its entry was seen again in
        # ASVS_HOLDOUT_SHOWN_AFTER later runs (default 3); computed here at
        # read time, so nothing has to run to expire it.
        def _held_out(h):
            _d = h.get("decision") if isinstance(h.get("decision"), dict) else {}
            if not (h.get("holdout") or _d.get("holdout")):
                return False
            _seen = h.get("seen_in_runs")
            _n = len(_seen) if isinstance(_seen, (list, tuple, set)) else int(_seen or 0)
            try:
                _after = int(os.environ.get("ASVS_HOLDOUT_SHOWN_AFTER") or 3)
            except ValueError:
                _after = 3
            return _n < _after

        def _load_tiers(tier_names, extra_names=()):
            resolved = {}
            for tn in tier_names:
                p = f"ASVS_{tn}_"
                resolved[tn] = {
                    "provider": _env_str(p + "PROVIDER"),
                    "model": _env_str(p + "MODEL"),
                    "max_tokens": _env_int(p + "MAX_TOKENS"),
                    "reasoning": _env_str(p + "REASONING"),
                    "temperature": _env_str(p + "TEMPERATURE"),
                    "timeout": _env_int(p + "TIMEOUT"),
                    "concurrency": _env_int(p + "CONCURRENCY"),
                    "stream": _env_flag(p + "STREAM"),
                }
            extras = {}
            for name in extra_names:
                extras[name] = _env_str(name)
            if _missing:
                raise RuntimeError(
                    f"[{AGENT_NAME}] MISSING REQUIRED ENVIRONMENT VARIABLES "
                    f"({len(_missing)}):\n"
                    + "\n".join(f"  - {k}" for k in sorted(_missing))
                    + "\n\nThese agents have no fallback defaults by design: config"
                    "\nlives in env, not in code. Set them as env_vars on the"
                    "\norchestrator agent in the Governor UI (downstream agents"
                    "\ninherit via the call chain), or on this agent directly if"
                    "\ninvoking it standalone."
                    "\n\nReference: agents/env/asvs_orchestrate.env or examples/bedrock.env"
                )
            return resolved, extras

        def _make_tier(resolved):
            def tier(name, **overrides):
                """Resolve a tier into call_llm kwargs.

                Returns {provider, model, params, timeout, concurrency}.
                `params` maps onto call_llm(parameters=...), `timeout` onto its
                timeout arg. Overrides apply to params keys; timeout/concurrency
                are lifted out. An override of None omits that key.
                """
                cfg = resolved[name]
                params = {"max_tokens": cfg["max_tokens"]}
                # none-means-omit. NOTE: for newer Claude models, reasoning_effort
                # is translated by llm_service into thinking={"type":"adaptive"}
                # + output_config={"effort": ...}. Omitting it turns adaptive
                # thinking OFF -- it is not a no-op.
                if cfg["reasoning"].lower() not in _OMIT:
                    params["reasoning_effort"] = cfg["reasoning"]
                if cfg["temperature"].lower() not in _OMIT:
                    params["temperature"] = float(cfg["temperature"])
                timeout = cfg["timeout"]
                concurrency = cfg["concurrency"]
                for k, v in overrides.items():
                    if k == "timeout":
                        timeout = v
                    elif k == "concurrency":
                        concurrency = v
                    elif v is None:
                        params.pop(k, None)
                    elif isinstance(v, str) and v.lower() in _OMIT:
                        # none-means-omit also applies to overrides, so
                        # tier(..., reasoning_effort="none") drops the param rather
                        # than injecting the literal string "none" (invalid at the API).
                        params.pop(k, None)
                    else:
                        params[k] = v
                # Temperature vs thinking is reconciled in Governor's llm_service from each
                # model's config (rejects_temperature[_with_thinking] /
                # requires_nonzero_temperature_with_thinking). Formerly a provider-name
                # rule copied into every agent; see harmonization 4e/5d.
                return {"provider": cfg["provider"], "model": cfg["model"],
                        "params": params, "timeout": timeout, "stream": cfg["stream"],
                        "concurrency": concurrency}
            return tier

        AGENT_NAME = "asvs_orchestrate"
        # The orchestrator makes no LLM calls itself, but it loads the tiers
        # for two reasons: (1) to fail fast with ONE complete error listing
        # every missing var, before spending 40 minutes of pipeline work only
        # to have a downstream agent die on config; (2) to log the resolved
        # tiers at startup so a run is reproducible from its own output.
        _resolved, _extras = _load_tiers(
            ("HEAVY", "MEDIUM", "LIGHT"),
            ("ASVS_PASS_CONCURRENCY", "ASVS_BUNDLE_MAX_SECTIONS",
             "ASVS_BUNDLE_MIN_SECTIONS", "ASVS_TINY_REPO_LOC_THRESHOLD",
             "ASVS_MULTI_COMPONENT_MODE", "ASVS_MAX_COMPONENT_CONCURRENCY",
             "ASVS_GITHUB_PUSH_CONCURRENCY"),
        )
        tier = _make_tier(_resolved)

        PASS_CONCURRENCY = int(_extras["ASVS_PASS_CONCURRENCY"])
        BUNDLE_MAX_SECTIONS = int(_extras["ASVS_BUNDLE_MAX_SECTIONS"])
        BUNDLE_MIN_SECTIONS = int(_extras["ASVS_BUNDLE_MIN_SECTIONS"])
        TINY_REPO_LOC_THRESHOLD = int(_extras["ASVS_TINY_REPO_LOC_THRESHOLD"])
        # Multi-component mode (large-repo decomposition). Opt-in: when
        # false (default) the orchestrator runs exactly as before. When
        # true, after download it detects components, materializes each into
        # a sub-namespace, runs the per-component pipeline under the job
        # runner up to MAX_COMPONENT_CONCURRENCY at a time, then aggregates.
        MULTI_COMPONENT_MODE = _extras["ASVS_MULTI_COMPONENT_MODE"].lower() in ("true", "1", "yes")
        MAX_COMPONENT_CONCURRENCY = int(_extras["ASVS_MAX_COMPONENT_CONCURRENCY"])

        # =============================================================
        # Rerun one step: rerunAgent + rerunInput
        # =============================================================
        # The pipeline's config is env on this agent, which downstream agents
        # inherit through the call chain; run on its own, a step such as
        # asvs_consolidate has none and fails at startup. So a single step is
        # rerun through here: rerunAgent names the agent, rerunInput is its
        # input as JSON -- a run-inputs:{output_directory} record pasted
        # whole, or just its "input" object -- with the <REDACTED> tokens put
        # back. Nothing else runs; the agent's output is returned as is.
        _rerun_agent = str(input_dict.get("rerunAgent") or "").strip()
        if _rerun_agent:
            _ri = input_dict.get("rerunInput") or "{}"
            try:
                _ri = json.loads(_ri) if isinstance(_ri, str) else _ri
            except json.JSONDecodeError as _rje:
                return {"outputText": f"Error: rerunInput is not JSON: {_rje}"}
            if isinstance(_ri, dict) and "input" in _ri and "agent" in _ri:
                if _ri["agent"] != _rerun_agent:
                    return {"outputText": (f"Error: rerunInput is a record for {_ri['agent']}, "
                                           f"but rerunAgent is {_rerun_agent}")}
                _ri = _ri["input"]
            if not isinstance(_ri, dict):
                return {"outputText": "Error: rerunInput must be a JSON object"}
            _left = [k for k, v in _ri.items() if isinstance(v, str) and "<REDACTED>" in v]
            if _left:
                return {"outputText": (f"Error: rerunInput still has <REDACTED> in {', '.join(_left)}; "
                                       f"put the token back first")}
            print(f"Rerunning {_rerun_agent} with the given input "
                  f"(env from asvs_orchestrate); nothing else runs.", flush=True)
            _res = await gofannon_client.call(agent_name=_rerun_agent, input_dict=_ri)
            _res = _res if isinstance(_res, dict) else {"outputText": str(_res)}
            # For asvs_bundle / asvs_audit: rerunStoreNamespaces (comma list)
            # and rerunPass write the returned per-section reports back as
            # "<rerunPass>/<section>.md", the keys the audit uses, so
            # consolidation picks them up on its next run. rerunOnlySections
            # (comma list) limits which are written. A section that failed
            # again is not written over the old report.
            _store_ns = [x.strip() for x in str(input_dict.get("rerunStoreNamespaces") or "").split(",")
                         if x.strip()]
            if _store_ns and _rerun_agent in ("asvs_bundle", "asvs_audit"):
                _pass = str(input_dict.get("rerunPass") or "").strip()
                if not _pass:
                    return {"outputText": "Error: rerunStoreNamespaces needs rerunPass "
                                          "(the pass name, e.g. api_and_data_integrity)",
                            "rerunOutput": _res.get("outputText", "")}
                try:
                    _jin = json.loads(_ri.get("inputText") or "{}")
                except Exception:
                    _jin = {}
                _chunk = _jin.get("asvs_sections") or ([_jin["asvs"]] if _jin.get("asvs") else [])
                if not _chunk:
                    return {"outputText": "Error: rerunInput names no sections (asvs or "
                                          "asvs_sections in its inputText); nothing stored",
                            "rerunOutput": _res.get("outputText", "")}
                _only = {x.strip() for x in str(input_dict.get("rerunOnlySections") or "").split(",")
                         if x.strip()}
                _parsed = _parse_audit_output(_res.get("outputText", ""), _chunk)
                _lines = []
                for _sid, (_rep, _sig) in _parsed.items():
                    if _only and _sid not in _only:
                        continue
                    # asvs_audit's failures are plain text ("Error: All analysis
                    # batches failed."), which _parse_audit_output reads as a
                    # single-section report and signals "ok".
                    if _sig == "ok" and (str(_rep or "").lstrip().startswith("Error")
                                         or "**Status:** ERROR" in str(_rep or "")[:2000]):
                        _sig = "error"
                    if _sig not in ("ok", "no_relevant_code"):
                        _lines.append(f"NOT stored {_sid}: {_sig} (old report kept)")
                        continue
                    for _nsn in _store_ns:
                        data_store.use_namespace(_nsn).set(f"{_pass}/{_sid}.md", _rep)
                    _lines.append(f"stored {_pass}/{_sid}.md in {', '.join(_store_ns)}")
                print("\n".join(_lines), flush=True)
                _res = {**_res, "outputText": "\n".join(_lines) + "\n\n" + _res.get("outputText", "")}
            return _res

        # =============================================================
        # Parse inputs
        # =============================================================
        source_repo = input_dict.get("sourceRepo", "")
        source_token = input_dict.get("sourceToken", "")
        # branch: optional, empty string means use the repo's default branch.
        # Useful for projects like apache/mina where master/trunk is abandoned
        # and active development lives on a version branch (e.g. 2.2.X).
        # Auditing the wrong branch wastes the entire run.
        branch = input_dict.get("branch", "").strip()
        # commit: optional exact ref to audit -- a commit SHA (full preferred,
        # abbreviated accepted) or any ref the GitHub API resolves. Wins over
        # branch when both are given. Pinning is what makes two runs
        # comparable: on a moving branch, scoping, findings and the discovery
        # snapshot (keyed by commit and level) all shift underneath a
        # comparison. Also required for ASVS_REUSE_DISCOVERY to hit.
        commit = input_dict.get("commit", "").strip()
        # One ref drives the commit lookup, the download, the logs and the
        # run metadata, so they cannot disagree.
        source_ref = commit or branch
        supplemental_data = input_dict.get("supplementalData", "")
        # Optional pointer to the project's canonical security / threat-model
        # document, passed through to the relevance filter as the top-priority
        # authority for its project security profile. Without it the filter can
        # only find docs whose path AND extension match its discovery patterns
        # -- which silently missed Camel's
        # docs/user-manual/modules/ROOT/pages/security-model.adoc, so the
        # profile was synthesised from AGENTS.md alone and the canonical
        # document was never consulted. Accepts a GitHub blob URL, a raw URL,
        # or a bare in-repo path.
        security_model_url = (
            input_dict.get("securityModelUrl")
            or input_dict.get("securityProfileUrl")
            or ""
        )
        output_repo = input_dict.get("outputRepo", "")
        output_token = input_dict.get("outputToken", "")
        output_directory = input_dict.get("outputDirectory", "")
        discover = input_dict.get("discover", "true")
        severity_threshold = input_dict.get("severityThreshold", "")
        consolidate = input_dict.get("consolidate", "true")
        level = input_dict.get("level", "")

        # clearCache and cleanStaleReports are no longer UI inputs — both
        # default to True. clearCache=True means every run wipes the cached
        # source namespace and re-downloads fresh. cleanStaleReports=True
        # means a fully successful run prunes stale reports from prior runs
        # in the same output directory (only when there are no failures).
        clear_cache = True
        clean_stale_reports = True

        # Optional reuse across runs (both default off):
        #   ASVS_KEEP_ANALYSIS_CACHE -- keep the HEAVY analysis caches through
        #     the clearCache wipe. Safe because they are keyed by each batch's
        #     files, prompt and inventory; a batch is reused only when all
        #     three match. Source is still re-downloaded and reports cleared.
        #   ASVS_REUSE_DISCOVERY -- reuse the discovery saved for this repo,
        #     commit and level instead of running discover. Every successful
        #     discovery is saved. With both on, a rerun after downstream-only
        #     changes (filter, consolidate) re-audits nothing, and A/B
        #     comparisons of downstream changes stop inheriting scoping
        #     variance. Turn REUSE off after changing discover itself.
        def _env_on(name):
            return str(os.environ.get(name, "")).strip().lower() in ("1", "true", "yes", "on")
        KEEP_ANALYSIS_CACHE = _env_on("ASVS_KEEP_ANALYSIS_CACHE")
        REUSE_DISCOVERY = _env_on("ASVS_REUSE_DISCOVERY")

        # RUN INSTRUMENTATION. Each step marks the clock and, where a metrics
        # endpoint is known, samples the serving counters; the step's cost is
        # the delta to the next mark. Optimisation work needs per-step numbers
        # (which step spends the time, whether the GPU is being reused well,
        # whether it is thrashing), and collecting them by hand around every
        # run does not scale.
        #
        #   ASVS_METRICS_ENDPOINTS="HEAVY=http://host:port,MEDIUM=http://host:port"
        #
        # A tier served by several hosts (LLMAO load-balances a model over
        # every healthy deployment) lists them all, separated by "|", or
        # repeats the tier: HEAVY=http://a:1|http://b:2 or HEAVY=...,HEAVY=...
        # Each host's counters are differenced on their own and the tier's
        # row is the sum, so sampling one host of two no longer reports half
        # the tier's traffic as all of it.
        #
        # Unset, timings are still recorded and only the GPU columns are
        # absent. Every call here is wrapped: instrumentation must never fail
        # a run or change its behaviour.
        import time as _time
        _METRIC_NAMES = ("prefix_cache_queries_total", "prefix_cache_hits_total",
                         "prompt_tokens_total", "generation_tokens_total",
                         "num_preemptions_total")
        _metrics_endpoints = {}     # tier -> [base url, ...]
        for _part in (os.environ.get("ASVS_METRICS_ENDPOINTS") or "").split(","):
            if "=" in _part:
                _k, _v = _part.split("=", 1)
                _k = _k.strip().upper()
                for _u in re.split(r"[|;\s]+", _v.strip()):
                    _u = _u.strip().rstrip("/")
                    if _k and _u and _u not in _metrics_endpoints.get(_k, []):
                        _metrics_endpoints.setdefault(_k, []).append(_u)
        _marks = []
        # Why a tier's counters were not sampled, said once per tier. One
        # run recorded LIGHT for every step and nothing
        # for HEAVY or MEDIUM, and nothing in the log said why: an
        # unreachable endpoint, an HTTP error and a server that reports none
        # of these counters all looked the same. A speed comparison needs the
        # HEAVY prefix-cache rate above all, so a missing tier has to say so.
        _metrics_problem = {}

        async def _gpu_sample():
            """{"TIER@url": {counter: value}} for every host that answered."""
            out = {}
            _hosts = [(_t, _b) for _t, _bs in _metrics_endpoints.items() for _b in _bs]

            async def _one_host(_tier, _base):
                # Deployments started with an API key answer /metrics with 401
                # unless it is sent. ASVS_METRICS_API_KEY_<TIER> overrides
                # ASVS_METRICS_API_KEY for one tier. Never logged.
                _key_env = ((os.environ.get(f"ASVS_METRICS_API_KEY_{_tier}") or "").strip()
                            or (os.environ.get("ASVS_METRICS_API_KEY") or "").strip())
                _hdrs = {"Authorization": f"Bearer {_key_env}"} if _key_env else None
                return _tier, _base, await http_client.get(f"{_base}/metrics", timeout=5.0,
                                                           headers=_hdrs)

            _answers = await asyncio.gather(*[_one_host(_t, _b) for _t, _b in _hosts],
                                            return_exceptions=True)
            for (_tier, _base), _ans in zip(_hosts, _answers):
                _why = None
                _key = f"{_tier}@{_base}"
                try:
                    if isinstance(_ans, BaseException):
                        raise _ans
                    _r = _ans[2]
                    _vals = {}
                    # Summed over label sets: a server serving more than one
                    # model, or reporting per engine, prints a line for each.
                    # Older vLLM names the prefix-cache counters gpu_prefix_*;
                    # those count only where the current names are absent.
                    _alias = {"gpu_prefix_cache_queries_total": "prefix_cache_queries_total",
                              "gpu_prefix_cache_hits_total": "prefix_cache_hits_total"}
                    _old = {}
                    for _line in _r.text.splitlines():
                        if not _line.startswith("vllm:"):
                            continue
                        _name = _line.split("{", 1)[0].split(" ", 1)[0][5:]
                        _dest = _vals if _name in _METRIC_NAMES else (
                            _old if _name in _alias else None)
                        if _dest is not None:
                            _mk = _alias.get(_name, _name)
                            try:
                                _dest[_mk] = _dest.get(_mk, 0.0) + float(_line.rsplit(" ", 1)[-1])
                            except ValueError:
                                pass
                    for _k, _v in _old.items():
                        _vals.setdefault(_k, _v)
                    if _vals:
                        out[_key] = _vals
                    elif _r.status_code in (401, 403):
                        _why = (f"HTTP {_r.status_code}: the host wants an API key; set "
                                f"ASVS_METRICS_API_KEY (or ASVS_METRICS_API_KEY_{_tier})")
                    elif _r.status_code != 200:
                        _why = f"HTTP {_r.status_code}"
                    else:
                        _why = "no vllm: counters in the answer"
                except Exception as _e:
                    _why = f"{type(_e).__name__}: {str(_e)[:120]}"
                if _why and _key not in _metrics_problem:
                    _metrics_problem[_key] = _why
                    print(f"  [metrics] {_tier} counters not sampled from {_base}/metrics "
                          f"({_why}); that host is missing from the tier's rows in "
                          f"_run_metrics.md", flush=True)
            return out

        async def _mark(name):
            try:
                _marks.append({"name": name, "t": _time.monotonic(), "snap": await _gpu_sample()})
            except Exception:
                pass

        def _step_rows():
            """[(step, seconds, {tier: delta}), ...] -- one row per completed step.

            Deltas are taken per host and summed per tier. A tier's delta
            carries "_hosts" = (hosts counted, hosts configured) when some
            host could not be counted for the step."""
            rows = []
            for _i in range(len(_marks) - 1):
                _a, _b = _marks[_i], _marks[_i + 1]
                _d = {}
                for _tier, _before in (_a.get("snap") or {}).items():
                    _after = (_b.get("snap") or {}).get(_tier) or {}
                    _one = {_k: _after.get(_k, 0.0) - _before.get(_k, 0.0)
                            for _k in _METRIC_NAMES if _k in _before and _k in _after}
                    # A serving restart resets the counters; a negative delta
                    # spans the restart and means nothing, so drop the
                    # numbers but keep a marker: the 2026-11-07 run lost
                    # gemma4-26b's rows for steps 4 and 4.5 to a restart, and
                    # the table simply had no MEDIUM line for them.
                    if _one and not any(_v < 0 for _v in _one.values()):
                        _d[_tier] = _one
                    elif _one:
                        _d[_tier] = {"_reset": True}
                # _d is keyed TIER@url; fold the hosts into their tier.
                _agg = {}
                for _tk, _one in _d.items():
                    _tier = _tk.split("@", 1)[0]
                    _t = _agg.setdefault(_tier, {"_ok": 0, "_reset_n": 0})
                    if _one.get("_reset"):
                        _t["_reset_n"] += 1
                        continue
                    _t["_ok"] += 1
                    for _k, _v in _one.items():
                        _t[_k] = _t.get(_k, 0.0) + _v
                _d = {}
                for _tier, _t in _agg.items():
                    _n = len(_metrics_endpoints.get(_tier, [])) or 1
                    if not _t["_ok"]:
                        _d[_tier] = {"_reset": True}
                        continue
                    _one = {_k: _v for _k, _v in _t.items() if not _k.startswith("_")}
                    if _t["_ok"] < _n:
                        _one["_hosts"] = (_t["_ok"], _n)
                    _d[_tier] = _one
                rows.append((_a["name"], _b["t"] - _a["t"], _d))
            return rows

        def _step_seconds(prefix):
            for _n, _secs, _ in _step_rows():
                if _n.startswith(prefix):
                    return _secs
            return None

        def _hit_rate(d):
            _q = d.get("prefix_cache_queries_total", 0.0)
            _h = d.get("prefix_cache_hits_total", 0.0)
            return (_h / _q) if _q else None

        def _heavy_rate_line():
            """Prefix-cache hit rate for the HEAVY tier during the audit step."""
            for _n, _secs, _d in _step_rows():
                if _n.startswith("3 audit") and "HEAVY" in _d:
                    _hr = _hit_rate(_d["HEAVY"])
                    if _hr is not None:
                        return f"{_hr:.3f}"
            return "null"

        def _metrics_report():
            _lines = ["# Run metrics", "",
                      "| step | minutes | tier | prefix-cache | prompt tok | gen tok | preemptions |",
                      "|---|---:|---|---:|---:|---:|---:|"]
            for _n, _secs, _d in _step_rows():
                if not _d:
                    _lines.append(f"| {_n} | {_secs/60:.1f} | - | - | - | - | - |")
                for _tier, _one in sorted(_d.items()):
                    if _one.get("_reset"):
                        _lines.append(f"| {_n} | {_secs/60:.1f} | {_tier} | "
                                      f"counters reset (serving restart) | - | - | - |")
                        continue
                    _hr = _hit_rate(_one)
                    _tier_cell = _tier + (f" ({_one['_hosts'][0]} of {_one['_hosts'][1]} hosts)"
                                          if _one.get("_hosts") else "")
                    _lines.append(
                        f"| {_n} | {_secs/60:.1f} | {_tier_cell} | "
                        f"{('%.0f%%' % (100*_hr)) if _hr is not None else '-'} | "
                        f"{_one.get('prompt_tokens_total', 0):,.0f} | "
                        f"{_one.get('generation_tokens_total', 0):,.0f} | "
                        f"{_one.get('num_preemptions_total', 0):,.0f} |")
            _total = sum(_r[1] for _r in _step_rows())
            _lines += ["", f"Total: {_total/60:.1f} min across {len(_step_rows())} step(s).", ""]
            if not _metrics_endpoints:
                _lines.append("Serving counters not collected: ASVS_METRICS_ENDPOINTS unset.")
            else:
                _lines.append("Counters are server-wide and include any other traffic on those hosts.")
                _lines.append("Hosts sampled: " + "; ".join(
                    f"{_t} {', '.join(_u.split('//', 1)[-1] for _u in _us)}"
                    for _t, _us in sorted(_metrics_endpoints.items())) + ".")
                for _key, _why in sorted(_metrics_problem.items()):
                    _t, _, _u = _key.partition("@")
                    _lines.append(f"{_t} {_u.split('//', 1)[-1]}: not sampled at least once ({_why}).")
            return "\n".join(_lines) + "\n"
        if KEEP_ANALYSIS_CACHE or REUSE_DISCOVERY:
            # Reuse only lines up run to run when the ref is pinned: the
            # discovery snapshot is keyed by commit, and the analysis cache by
            # file content. On a moving branch both miss silently.
            print(f"  Reuse (from env): discovery={'on' if REUSE_DISCOVERY else 'off'}, "
                  f"analysis cache={'kept' if KEEP_ANALYSIS_CACHE else 'wiped'}"
                  + ("" if commit else "  (WARNING: no commit input; reuse keys on the "
                                       "resolved HEAD and will miss when the branch moves)"),
                  flush=True)

        if isinstance(discover, str):
            discover = discover.lower() in ("true", "1", "yes")
        if isinstance(consolidate, str):
            consolidate = consolidate.lower() in ("true", "1", "yes")

        level = level.strip().upper()
        if level and not level.startswith("L"):
            level = f"L{level}"
        LEVEL_ORDER = {"L1": 1, "L2": 2, "L3": 3}
        max_level_num = LEVEL_ORDER.get(level, 3)

        if not source_repo:
            return {"outputText": "Error: sourceRepo is required (e.g., 'apache/airflow')"}

        # Reports are published unredacted to a single destination:
        # outputRepo/outputToken. The former private-repo carve-out (full →
        # private, redacted → public) has been removed.
        push_repo = output_repo
        push_token = output_token

        # Derive repo name, path prefix, and namespace from sourceRepo
        _source = source_repo.strip().strip("/")
        _gh_match = re.match(
            r'(?:https?://)?github\.com/([^/]+)/([^/]+?)(?:\.git)?(?:/tree/[^/]+(?:/(.+))?)?$',
            _source,
        )
        if _gh_match:
            repo_owner_name = f"{_gh_match.group(1)}/{_gh_match.group(2)}"
            repo_short_name = _gh_match.group(2)
            source_path_prefix = _gh_match.group(3) or ""
        else:
            source_parts = _source.split("/")
            if len(source_parts) < 2:
                return {"outputText": f"Error: sourceRepo must be owner/repo format, got '{source_repo}'"}
            repo_owner_name = f"{source_parts[0]}/{source_parts[1]}"
            repo_short_name = source_parts[1]
            source_path_prefix = "/".join(source_parts[2:]) if len(source_parts) > 2 else ""

        download_source = repo_owner_name
        if source_path_prefix:
            download_source += f"/{source_path_prefix}"

        code_namespace = f"files:{download_source}"

        namespaces = [code_namespace]
        if supplemental_data:
            for ns in supplemental_data.split(","):
                ns = ns.strip()
                if ns and ns not in namespaces:
                    namespaces.append(ns)

        # Fetch latest commit hash. If branch is specified, query that branch's
        # HEAD via ?sha={branch}; otherwise GitHub returns the default branch's
        # HEAD. Branch is logged either way so the run record shows which line
        # of the project was audited.
        source_headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if source_token:
            source_headers["Authorization"] = f"Bearer {source_token}"
        try:
            commits_url = f"https://api.github.com/repos/{repo_owner_name}/commits?per_page=1"
            if source_ref:
                commits_url += f"&sha={source_ref}"
            commits_resp = await http_client.get(commits_url, headers=source_headers)
            commits_data = commits_resp.json()
            commit_hash = commits_data[0]["sha"][:7]
            if commit:
                print(f"  Source commit: {commit} @ {commit_hash} (pinned)", flush=True)
            elif branch:
                print(f"  Source branch: {branch} @ {commit_hash}", flush=True)
            else:
                print(f"  Source branch: (default) @ {commit_hash}", flush=True)
        except Exception as e:
            print(f"  WARNING: Could not fetch commit hash ({e}), using 'latest'", flush=True)
            commit_hash = "latest"

        # ---- Output repository, before any audit work ---------------------
        # The token every push uses (push_token): checking another one
        # would pass a run that then fails at push time.
        _problem = await _output_repo_problem(http_client, output_repo, output_token)
        if _problem:
            print(f"  ERROR: {_problem}", flush=True)
            return {"outputText": f"Error: {_problem}. Nothing was audited."}
        if output_repo:
            print(f"  Output repository: {output_repo} (token can push)", flush=True)

        # ---- Memory (ISSUE-033) ------------------------------------------
        # ASVS_MEMORY=true needs memory on, and a runner who may write it:
        # fail now, not after an hour of audit. Then say what memory already
        # holds for this repo. Reads only inform the log for now; the steps
        # still load profile, guidance and findings from the data store.
        if _MEMORY_FLAG:
            _mem = globals().get("memory")
            if _mem is None or not getattr(_mem, "enabled", False):
                return {"outputText": (
                    "Error: ASVS_MEMORY is on, but this gofannon has no memory "
                    "(MEMORY_ENABLED is off, or it predates ISSUE-033). Turn "
                    "memory on, or unset ASVS_MEMORY.")}
            if not getattr(_mem, "can_write", False):
                return {"outputText": (
                    "Error: ASVS_MEMORY is on, but you may not write memory. "
                    "A site admin, or a uid in MEMORY_WRITERS, can run with it.")}
            print(f"[memory] on: copying what this run learns to {_mem.domains[0]}",
                  flush=True)
            # Counts, not a page of results: the limit is the service's
            # maximum, and a full page says "or more". Findings a person set
            # aside (duplicates, false positives, by design) are inactive, so
            # they are counted apart; the compare step matches against both,
            # which is why its count used to be higher than this one.
            _CAP = 1000
            _prior = {}
            _set_aside = 0
            for _k, _r in (("security-profile", repo_owner_name),
                           ("domain-map", download_source),
                           ("fp-guidance", download_source),
                           ("finding", download_source)):
                try:
                    _prior[_k] = len(await _mem.search(None, origin=f"asvs:{_k}:{_r}", limit=_CAP))
                    if _k == "finding":
                        _set_aside = len(await _mem.search(
                            None, origin=f"asvs:{_k}:{_r}", limit=_CAP,
                            include_inactive=True)) - _prior[_k]
                except Exception as _me:
                    print(f"[memory] WARN: search failed ({type(_me).__name__}: {_me})",
                          flush=True)
                    _prior[_k] = 0
            print("[memory] already known about " + download_source + ": "
                  + ", ".join(f"{n}{'+' if n >= _CAP else ''} {k}" for k, n in _prior.items())
                  + (f" ({_set_aside} more inactive: set aside in triage or superseded)" if _set_aside > 0 else ""),
                  flush=True)
            if any(_prior.values()):
                try:
                    _brief = await _mem.recall(
                        f"{download_source} security findings, declined findings, "
                        f"false positives, security profile and domains")
                    if _brief.get("brief"):
                        print("[memory] recall:\n" + _brief["brief"], flush=True)
                except Exception as _me:
                    print(f"[memory] WARN: recall failed ({type(_me).__name__}: {_me})",
                          flush=True)

        # ---- Guidance pack (scans that remember) ------------------------
        # guidanceSource: "both" (default), "datastore" or "memory". Memory
        # guidance for this repo -- what people wrote in triage, accepted
        # proposals, and the accepted digest -- goes into one data-store
        # namespace for this run, audit_guidance:memory:{repo}@{commit},
        # which audit, bundle and the relevance filter read like any other
        # audit_guidance namespace: the "Project Security Guidance
        # (Authoritative)" block, and citable in drops. Always use (policy)
        # entries go in whole; the accepted digest replaces the other entries
        # when there is one; otherwise they go in newest first up to
        # ASVS_GUIDANCE_MAX_CHARS. Findings a person dismissed before go in as
        # one file, so the audit knows what was decided here.
        guidance_source = (input_dict.get("guidanceSource") or "both").strip().lower()
        if guidance_source not in ("both", "datastore", "memory"):
            return {"outputText": f"Error: guidanceSource is both, datastore or memory, not {guidance_source!r}"}
        guidance_used = {"source": guidance_source, "entries": [], "digest": None,
                         "dismissed": 0, "namespaces": []}
        _gmem = globals().get("memory")
        _gmem_on = _gmem is not None and getattr(_gmem, "enabled", False)

        # ---- Guidance upkeep: proposals and the digest draft -----------
        # Nothing here is run by hand. Before the pack is built:
        #   1. Legacy audit_guidance namespaces listed in
        #      ASVS_GUIDANCE_PROPOSE_NAMESPACES become proposals in triage
        #      (asvs_guidance_propose; a file is proposed once). Listed, not
        #      every supplementalData namespace: private guidance stays out of
        #      memory until who may read it is settled.
        #   2. When people decided findings or wrote guidance since the
        #      accepted digest (or there is none yet), asvs_guidance_digest
        #      drafts a new version for triage. This scan still uses the last
        #      accepted one: a draft loads only once a person accepts it.
        # ASVS_GUIDANCE_UPKEEP=false turns both off. Best-effort: a failure is
        # logged and the scan goes on.
        _upkeep = (os.environ.get("ASVS_GUIDANCE_UPKEEP") or "true").strip().lower() not in (
            "0", "false", "no", "off")
        # IN THE BACKGROUND. Neither step changes this scan -- proposals and
        # drafts load only once a person accepts them -- so the scan no
        # longer waits for them: a digest draft is a MEDIUM call with
        # reasoning over every decision for the repo. The task is awaited
        # before the run returns. ASVS_GUIDANCE_UPKEEP_WAIT=true runs it
        # first, as before.
        _bg_tasks = []

        async def _guidance_upkeep():
            _prop_ns = [n.strip() for n in (os.environ.get("ASVS_GUIDANCE_PROPOSE_NAMESPACES") or "").split(",")
                        if n.strip().startswith("audit_guidance:")]
            if _prop_ns:
                try:
                    _pr = json.loads((await gofannon_client.call(
                        agent_name="asvs_guidance_propose",
                        input_dict={"inputText": json.dumps({"repo": repo_owner_name,
                                                             "namespaces": _prop_ns})},
                    )).get("outputText") or "{}")
                    print(f"[guidance] proposals from {', '.join(_prop_ns)}: "
                          f"{len(_pr.get('written') or [])} new, {len(_pr.get('skipped') or [])} "
                          f"proposed before" + (f" ({_pr['error']})" if _pr.get("error") else ""),
                          flush=True)
                except Exception as _ue:
                    print(f"[guidance] WARN: could not propose legacy guidance ({type(_ue).__name__}: {_ue})",
                          flush=True)
            try:
                _g0 = await _gmem.guidance(repo_owner_name, None)
                _since = ((_g0.get("digest") or {}).get("created")) or ""
                _new_g = [e for e in _g0.get("entries") or [] if (e.get("created") or "") > _since]
                _new_d = [h for h in await _gmem.search(
                              None, domain="*", include_inactive=True, disposition="any", limit=1000,
                              origins=sorted({f"asvs:finding:{download_source}", f"asvs:finding:{repo_owner_name}"}
                                             | {f"{o.strip()}:finding:{repo_owner_name}"
                                                for o in (os.environ.get("ASVS_OTHER_FINDING_ORIGINS") or "").split(",") if o.strip()}))
                          if h.get("disposition") != "valid" and not _held_out(h)
                          and (h.get("decided_at") or "") > _since]
                if _new_g or _new_d:
                    _dr = json.loads((await gofannon_client.call(
                        agent_name="asvs_guidance_digest",
                        input_dict={"inputText": json.dumps({"repo": repo_owner_name,
                                                             "audited": sorted({repo_owner_name, download_source})})},
                    )).get("outputText") or "{}")
                    if _dr.get("written"):
                        print(f"[guidance] {len(_new_g) + len(_new_d)} decision(s) since the accepted "
                              f"digest: drafted version {_dr.get('version')} ({_dr['written']}) for "
                              f"triage; this scan uses the accepted one", flush=True)
                    else:
                        print(f"[guidance] digest: {_dr.get('error') or 'no new version needed'}", flush=True)
            except Exception as _ue:
                print(f"[guidance] WARN: could not draft the digest ({type(_ue).__name__}: {_ue})",
                      flush=True)

        if (_upkeep and guidance_source != "datastore" and _gmem_on
                and getattr(_gmem, "can_write", False)):
            if _env_on("ASVS_GUIDANCE_UPKEEP_WAIT"):
                await _guidance_upkeep()
            else:
                _bg_tasks.append(asyncio.create_task(_guidance_upkeep()))
                print("[guidance] proposals and the digest draft run in the background; "
                      "this scan uses the accepted digest", flush=True)

        if guidance_source == "memory":
            # Memory only: drop the data store's audit_guidance namespaces.
            _kept = [n.strip() for n in (supplemental_data or "").split(",")
                     if n.strip() and not n.strip().startswith("audit_guidance:")]
            _dropped = [n.strip() for n in (supplemental_data or "").split(",")
                        if n.strip().startswith("audit_guidance:")]
            if _dropped:
                print(f"[guidance] guidanceSource=memory: not loading {', '.join(_dropped)}", flush=True)
            supplemental_data = ",".join(_kept)
            namespaces = [n for n in namespaces if not n.startswith("audit_guidance:")]
        guidance_used["namespaces"] = [n for n in namespaces if n.startswith("audit_guidance:")]
        if guidance_source != "datastore" and not _gmem_on:
            print("[guidance] memory is off on this Governor; scanning with the data "
                  "store's guidance only", flush=True)
        elif guidance_source != "datastore":
            try:
                _gmin = (os.environ.get("ASVS_GUIDANCE_MIN_TRUST") or "human").strip().lower()
                _gmax = int(os.environ.get("ASVS_GUIDANCE_MAX_CHARS") or "30000")
                _g = await _gmem.guidance(repo_owner_name, "asvs", min_trust=_gmin)
                # Skip a memory copy of a file the data store already gives
                # this run (an imported audit_guidance file), so nothing is
                # read twice.
                _loaded_keys = set()
                if guidance_source == "both":
                    for _gn in guidance_used["namespaces"]:
                        try:
                            for _gk in data_store.use_namespace(_gn).list_keys() or []:
                                _loaded_keys.add(f"{_gn}::{_gk}")
                        except Exception:
                            pass
                _entries = [e for e in _g.get("entries") or []
                            if not any(src in _loaded_keys for src in (e.get("source") or []))]
                _digest = _g.get("digest")
                _files, _used_ids, _chars = {}, [], 0

                def _gfile(e):
                    _kind = {"policy": "Always use", "decision": "Decision",
                             "convention": "Context"}.get(e.get("type"), e.get("type"))
                    return (f"# {e.get('title') or e.get('summary') or e['id']}\n\n"
                            f"{_kind} for {repo_owner_name}, from memory entry {e['id']} "
                            f"(written by {e.get('author')}).\n\n{(e.get('body') or '').strip()}\n")

                for e in _entries:
                    if e.get("always"):
                        _files[f"memory-{e['id']}.md"] = _gfile(e)
                        _used_ids.append(e["id"])
                        _chars += len(_files[f"memory-{e['id']}.md"])
                if _digest:
                    _files["memory-digest.md"] = (
                        f"# Audit guidance digest for {repo_owner_name}\n\n"
                        f"Accepted digest, memory entry {_digest['id']}.\n\n"
                        f"{(_digest.get('body') or '').strip()}\n")
                    _used_ids.append(_digest["id"])
                    guidance_used["digest"] = _digest["id"]
                else:
                    for e in _entries:
                        if e.get("always"):
                            continue
                        _t = _gfile(e)
                        if _chars + len(_t) > _gmax:
                            print(f"[guidance] ASVS_GUIDANCE_MAX_CHARS ({_gmax}) reached; "
                                  f"{e['id']} and older left out", flush=True)
                            break
                        _files[f"memory-{e['id']}.md"] = _t
                        _used_ids.append(e["id"])
                        _chars += len(_t)
                # What people dismissed before in this repo.
                _dis = []
                try:
                    _dis = await _gmem.search(None, domain="*", include_inactive=True,
                                              disposition="any", limit=1000,
                                              origins=[f"asvs:finding:{download_source}",
                                                       f"asvs:finding:{repo_owner_name}",
                                                       *[f"{o.strip()}:finding:{repo_owner_name}"
                                                         for o in (os.environ.get("ASVS_OTHER_FINDING_ORIGINS") or "").split(",") if o.strip()]])
                except Exception as _ge:
                    print(f"[guidance] WARN: could not read earlier decisions "
                          f"({type(_ge).__name__}: {_ge})", flush=True)
                if _digest:
                    _newer = sum(1 for h in _dis
                                 if (h.get("decided_at") or "") > (_digest.get("created") or ""))
                    if _newer:
                        print(f"[guidance] {_newer} decision(s) are newer than the accepted "
                              f"digest {_digest['id']}; run asvs_guidance_digest for "
                              f"{repo_owner_name} to draft a new version", flush=True)
                _held = sum(1 for h in _dis if _held_out(h))
                if _held:
                    print(f"[guidance] {_held} decision(s) held out for evaluation; "
                          f"not listed as already decided", flush=True)
                _dis = [h for h in _dis if h.get("disposition") in
                        ("fp_wrong", "fp_context", "duplicate", "by_design") and not _held_out(h)]
                if _dis:
                    _label = {"fp_wrong": "false positive", "fp_context": "false positive (context)",
                              "duplicate": "duplicate", "by_design": "by design"}
                    _lines = [f"# Findings already decided in {repo_owner_name}", "",
                              "A person decided each of these on an earlier scan. Don't report "
                              "them again unless the code has changed in a way that makes the "
                              "reason no longer true.", ""]
                    for h in _dis[:200]:
                        _f = ((h.get("evidence") or {}).get("finding") or {}).get("file") or ""
                        _lines.append(f"- {h.get('title') or h.get('summary')}"
                                      + (f" (`{_f}`)" if _f else "")
                                      + f": {_label.get(h['disposition'])}, "
                                      + " ".join(str(h.get("why") or "").split())[:300])
                    _files["memory-dismissed.md"] = "\n".join(_lines) + "\n"
                    guidance_used["dismissed"] = len(_dis)
                if _files:
                    _pack_ns = f"audit_guidance:memory:{repo_owner_name}@{commit_hash}"
                    _pns = data_store.use_namespace(_pack_ns)
                    for _old in list(_pns.list_keys() or []):
                        if _old not in _files:
                            try:
                                _pns.delete(_old)
                            except Exception:
                                pass
                    _pns.set_many(_files)
                    if _pack_ns not in namespaces:
                        namespaces.append(_pack_ns)
                    supplemental_data = ",".join(
                        [n for n in (supplemental_data or "").split(",") if n.strip()] + [_pack_ns])
                    guidance_used["entries"] = _used_ids
                    guidance_used["namespaces"].append(_pack_ns)
                    try:
                        await _gmem.used(_used_ids, "loaded")
                    except Exception as _ge:
                        print(f"[guidance] WARN: could not record use ({_ge})", flush=True)
                print(f"[guidance] memory: {len(_used_ids)} guidance entr"
                      f"{'y' if len(_used_ids) == 1 else 'ies'}"
                      f"{' (accepted digest ' + _digest['id'] + ')' if _digest else ''}, "
                      f"{guidance_used['dismissed']} earlier decision(s)"
                      + (f" -> {_pack_ns}" if _files else ""), flush=True)
            except Exception as _ge:
                print(f"[guidance] WARN: could not build the memory guidance pack "
                      f"({type(_ge).__name__}: {_ge}); continuing without it", flush=True)

        # ---- Output path layout (scans-style) ----------------------------
        # outputDirectory is the user-supplied base only (e.g. "scans"). The
        # pipeline builds the rest:
        #   {base}/{segments-below-org}/{leaf}
        # where segments-below-org mirrors the repo path under apache/ as
        # nested directories, and leaf encodes the scan identity:
        #   {segments}-{YYYY-MM-DD}-{short_sha}
        # The audit model is NOT in the path (it lives in metadata.yml). The
        # segments reflect the REAL path only: a whole-repo run is single
        # (fineract -> fineract-DATE-SHA), and doubling happens ONLY when a
        # real sub-path exists (superset/superset -> superset-superset-...).
        # See the detailed note on the assignment below.
        from datetime import datetime, timezone
        scan_date_dt = datetime.now(timezone.utc)
        scan_date_ymd = scan_date_dt.strftime("%Y-%m-%d")
        short_sha = commit_hash  # already 7-char (or "latest")

        # segments below the org reflect the REAL path only. The leaf name is
        # {project}[-{sub-path-segments}]-{date}-{sha}: it doubles ONLY when a
        # real source_path_prefix exists (e.g. superset/superset -> nesting
        # superset/superset, leaf superset-superset-...). A run on all of a
        # repo (no sub-path) is single (fineract -> fineract-..., NOT
        # fineract-fineract). Nothing is synthesized.
        if source_path_prefix:
            comp_segs = [p for p in source_path_prefix.split("/") if p]
            segments_below_org = [repo_short_name] + comp_segs
        else:
            segments_below_org = [repo_short_name]

        nesting_path = "/".join(segments_below_org)
        leaf_stem = "-".join(segments_below_org)
        leaf_dir = f"{leaf_stem}-{scan_date_ymd}-{short_sha}"

        base_dir = output_directory.strip("/")
        output_directory = f"{base_dir}/{nesting_path}/{leaf_dir}"
        push_directory = output_directory

        # Captured for metadata.yml (written at end of run). 'repo' reflects
        # the real path: apache/<repo>, plus the sub-path only if one exists
        # (e.g. apache/superset for a whole-repo run; apache/superset/superset
        # or apache/airflow/providers/google when a sub-path is scanned).
        scan_project = repo_short_name
        scan_repo_full = repo_owner_name + (f"/{source_path_prefix}" if source_path_prefix else "")
        scan_meta = {
            "project": scan_project,
            "repo": scan_repo_full,
            "head_sha": commit_hash,
            "short_sha": short_sha,
            "scan_date": scan_date_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "asvs_level_input": input_dict.get("asvsLevel") or input_dict.get("asvs_level") or "",
            "branch": branch or "",
            "commit_pin": commit or "",
            "leaf_dir": leaf_dir,
        }

        # Source identifier appended to every report commit message so each
        # commit reads as "<commit subject> [source: owner/repo[/path] @ sha]"
        # and you can grep history by source repo or by commit hash. Format
        # is stable across all per-section, consolidated, issues, and
        # redacted pushes.
        source_id_path = repo_owner_name
        if source_path_prefix:
            source_id_path += f"/{source_path_prefix}"
        source_id = f"{source_id_path} @ {commit_hash}"

        # ---- Cross-reference: snapshot open issues & PRs (best-effort) ----
        # Pin a snapshot of the repo's open issues and open PRs (with changed
        # files) to this exact commit, stored in issues_prs:{repo}@{sha}, so
        # the post-consolidation cross-reference compares findings against a
        # fixed point (what was open as of commit_hash) rather than a moving
        # branch. Keyed on the GitHub repo (repo_owner_name, no sub-path),
        # which is also what the compare step reads. Best-effort: a failure
        # here must not abort the audit.
        # Dependencies whose code was audited alongside this repo have their
        # own trackers, and a finding in weblib belongs against weblib's
        # issues. Any supplemental namespace of the form
        # files:{owner}/{repo}[/path] is such a dependency, so snapshot it too.
        # Its issues are pinned under the same commit key as this audit: the
        # dependency's own commit is not what this run is keyed on, and the
        # snapshot only has to be reproducible for this audit.
        _xref_repos = [repo_owner_name]
        for _ns in (supplemental_data or "").split(","):
            _ns = (_ns or "").strip()
            if not _ns.startswith("files:"):
                continue
            _parts = _ns[len("files:"):].split("/")
            if len(_parts) >= 2:
                _dep = f"{_parts[0]}/{_parts[1]}"
                if _dep and _dep != repo_owner_name and _dep not in _xref_repos:
                    _xref_repos.append(_dep)
        # Fetched in the background while the source is downloaded,
        # profiled, discovered and audited; awaited before consolidation,
        # which is the first step that reads it. It used to hold up the start
        # of the run for one GraphQL walk per repository.
        async def _snapshot_issues():
            _extra = []
            for _xr in _xref_repos:
                try:
                    snap_resp = await gofannon_client.call(
                        agent_name="asvs_fetch_issues_prs",
                        input_dict={"inputText": json.dumps({
                            "repo": _xr,
                            "sha": commit_hash,
                            "token": source_token,
                        })},
                    )
                    _snap = json.loads(snap_resp.get("outputText", "{}"))
                    if "error" in _snap:
                        print(f"  WARNING: issue/PR snapshot failed for {_xr}: "
                              f"{_snap['error']}", flush=True)
                        continue
                    _c = _snap.get("counts", {})
                    _done = "complete" if _snap.get("complete", True) else "INCOMPLETE"
                    print(f"  Issue/PR snapshot ({_done}) {_xr}: {_c.get('issues','?')} open, "
                          f"{_c.get('closed_issues','?')} closed issue(s), "
                          f"{_c.get('prs','?')} PRs @ {commit_hash}", flush=True)
                    if _xr != repo_owner_name:
                        _extra.append({"repo": _xr, "sha": commit_hash})
                except Exception as e:
                    print(f"  WARNING: issue/PR snapshot call failed for {_xr} ({e})",
                          flush=True)
            return _extra

        _xref_extra = []
        _xref_task = asyncio.create_task(_snapshot_issues())
        _bg_tasks.append(_xref_task)

        # Per-section reports go into CouchDB instead of GitHub. The
        # previous approach committed each per-section report to the
        # private repo, which surfaced one entry on the public
        # commits@tooling.apache.org mailing list per section (often
        # with finding titles in the diff). Now they're stored in a
        # CouchDB namespace keyed by output_directory; consolidate reads
        # from the same namespace. Only consolidated.md, issues.md, and
        # their redacted variants still go to GitHub.
        reports_namespace = f"audit-reports:{output_directory}"

        print(f"  Output directory: {output_directory}", flush=True)
        print(f"  Reports namespace: {reports_namespace}", flush=True)

        # ---- Record every sub-agent's input -------------------------------
        # Rerunning one step of a finished run (one bundle, consolidation, the
        # patch step) needs exactly the input the orchestrator gave it, which
        # used to exist only inside this function. Each call's input is saved
        # to run-inputs:{output_directory}, keyed "<seq>-<agent>[-<first
        # section>].json", with tokens replaced by <REDACTED>: paste the
        # "input" object into that agent's Run box and put the token back.
        # ASVS_RECORD_INPUTS=false turns it off.
        _inputs_ns_name = f"run-inputs:{output_directory}"
        _record_inputs = (os.environ.get("ASVS_RECORD_INPUTS") or "true").strip().lower() \
            not in ("0", "false", "no", "off")
        # A key that names a credential: ends in token/password/secret/apikey,
        # or is "pat" itself. Not "path" or "patches".
        _secret_key_re = re.compile(r"(?i)(?:token|password|secret|api[_-]?key)$|(?:^|_)pat$")

        def _redact_input(obj):
            if isinstance(obj, dict):
                return {k: ("<REDACTED>" if _secret_key_re.search(str(k)) and v else _redact_input(v))
                        for k, v in obj.items()}
            if isinstance(obj, list):
                return [_redact_input(v) for v in obj]
            if isinstance(obj, str):
                if obj.lstrip().startswith(("{", "[")):
                    try:
                        return json.dumps(_redact_input(json.loads(obj)))
                    except Exception:
                        pass
                # "key: value" lines, the shape of several agents' inputText.
                # Only the key names agents take credentials under, so report
                # or guidance text with "csrf_token:" or "max_tokens:" in it
                # is left alone; the value scrub below catches the rest.
                return re.sub(r"(?im)^(\s*(?:pat|token|github_token|personal_access_token|"
                              r"source_?token|output_?token|password|api_?key)\s*:\s*)\S.*$",
                              r"\1<REDACTED>", obj)
            return obj

        if _record_inputs:
            # Numbering restarts at 0001 each run; a rerun into the same
            # output directory would otherwise leave the earlier run's
            # higher-numbered records mixed in with this one's.
            try:
                data_store.use_namespace(_inputs_ns_name).clear()
            except Exception as _clr_e:
                print(f"  [inputs] WARN: could not clear {_inputs_ns_name}: {_clr_e}", flush=True)

        _orig_call = gofannon_client.call
        _call_seq = [0]

        async def _recording_call(*args, **kwargs):
            if _record_inputs:
                try:
                    _call_seq[0] += 1
                    _agent = kwargs.get("agent_name") or (args[0] if args else "agent")
                    _inp = kwargs.get("input_dict") or (args[1] if len(args) > 1 else {})
                    _label = ""
                    try:
                        _j = json.loads((_inp or {}).get("inputText") or "{}")
                        _secs = _j.get("asvs_sections") or ([_j["asvs"]] if _j.get("asvs") else [])
                        if _secs:
                            _label = f"-{_secs[0]}"
                    except Exception:
                        pass
                    _blob = json.dumps({"agent": _agent, "input": _redact_input(_inp)}, indent=2)
                    # Tokens also travel as bare lines (asvs_download_repo's
                    # "repo\ntoken"), with no key to match: scrub the run's
                    # own token values, and anything shaped like a GitHub one.
                    for _secret in {source_token, output_token}:
                        if _secret and len(_secret) >= 8:
                            _blob = _blob.replace(_secret, "<REDACTED>")
                    _blob = re.sub(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
                                   "<REDACTED>", _blob)
                    data_store.use_namespace(_inputs_ns_name).set(
                        f"{_call_seq[0]:04d}-{_agent}{_label}.json", _blob)
                except Exception as _rec_e:
                    print(f"  [inputs] WARN: could not record an input: {_rec_e}", flush=True)
            return await _orig_call(*args, **kwargs)

        gofannon_client.call = _recording_call
        if _record_inputs:
            print(f"  Sub-agent inputs recorded in: {_inputs_ns_name}", flush=True)
        print(f"  Pass concurrency: {PASS_CONCURRENCY}", flush=True)
        print("  Resolved model tiers (from env; inherited by all downstream agents):", flush=True)
        for _tn in ("HEAVY", "MEDIUM", "LIGHT"):
            _c = tier(_tn)
            print(f"    {_tn:<6} {_c['provider']}/{_c['model']} "
                  f"max_tokens={_c['params']['max_tokens']} "
                  f"reasoning={_c['params'].get('reasoning_effort', 'omitted')} "
                  f"temperature={_c['params'].get('temperature', 'omitted')} "
                  f"timeout={_c['timeout']}s concurrency={_c['concurrency']}",
                  flush=True)
        # If these three lines show identical params across tiers on a config
        # whose tiers should differ, suspect Governor's run-time LLM settings
        # (dependencies.py:277): they override max_tokens/temperature/
        # reasoning_effort per "provider/model", so on a single-model config
        # one override flattens all three tiers. Leave LLM settings unset.
        # Which tiers the run metrics will cover. A tier missing from
        # ASVS_METRICS_ENDPOINTS is never sampled and leaves no trace except
        # its absence from _run_metrics.md: on one run
        # only LIGHT was sampled and nothing said why.
        if _metrics_endpoints:
            _unsampled = [t for t in ("HEAVY", "MEDIUM", "LIGHT") if t not in _metrics_endpoints]
            print(f"  Run metrics: sampling "
                  + ", ".join(f"{_t} ({len(_us)} host{'s' if len(_us) != 1 else ''})"
                              for _t, _us in sorted(_metrics_endpoints.items()))
                  + (f"; NOT sampling {', '.join(_unsampled)} (not in ASVS_METRICS_ENDPOINTS)"
                     if _unsampled else ""), flush=True)
        else:
            print("  Run metrics: no serving counters (ASVS_METRICS_ENDPOINTS unset)", flush=True)
        print(f"  Bundling: max={BUNDLE_MAX_SECTIONS} sections/call, min={BUNDLE_MIN_SECTIONS}", flush=True)
        print(f"  Publishing (unredacted) to: {output_repo}", flush=True)

        all_outputs = []
        successes = []
        failures = []
        report_directories = []
        _touchstone_verdict = None   # Touchstone's verdict, returned for the run record
        _run_health = {}
        # What the run's short summary (its outputText) reports. The report
        # itself is in GitHub and memory; Governor stores whatever an agent
        # returns with the run, so the full text no longer goes there.
        _run_summary = {"findings": None, "by_severity": {}, "memory_written": None,
                        "memory_seen_again": None, "cross_reference": None}

        # =============================================================
        # ASVS-level filtering
        # =============================================================
        asvs_level_cache = {}

        def load_asvs_levels():
            if asvs_level_cache:
                return
            try:
                # Load the ASVS namespace in one shot via get_all() rather
                # than list_keys() followed by per-key get() calls. With
                # ~345 requirements the old shape was ~346 HTTP calls;
                # get_all() is one call regardless of N.
                asvs_ns = data_store.use_namespace("asvs")
                all_data = asvs_ns.get_all() or {}
                req_items = {k: v for k, v in all_data.items() if k.startswith("asvs:requirements:")}
                skipped_empty = 0
                skipped_bad_level = []
                for rk, req in req_items.items():
                    if not req:
                        skipped_empty += 1
                        continue
                    section_id = rk.replace("asvs:requirements:", "")
                    try:
                        asvs_level_cache[section_id] = int(req.get("level", 1))
                    except (TypeError, ValueError):
                        # Don't let one malformed entry abort the whole
                        # cache load; record it and continue so the
                        # coverage report can warn the operator.
                        skipped_bad_level.append(section_id)
                print(f"  Loaded ASVS levels for {len(asvs_level_cache)} sections", flush=True)
                if skipped_empty or skipped_bad_level:
                    print(
                        f"    WARNING: skipped {skipped_empty} empty + "
                        f"{len(skipped_bad_level)} malformed-level entries "
                        f"out of {len(req_keys)} keys"
                        + (f"; malformed: {skipped_bad_level[:10]}" if skipped_bad_level else ""),
                        flush=True,
                    )
            except Exception as e:
                print(f"  WARNING: Could not load ASVS levels: {e}", flush=True)

        def filter_sections_by_level(sections):
            """Filter sections by level, AND drop any IDs not present in the
            authoritative ASVS data store.

            Belt-and-suspenders: discovery now validates its output too, but
            this protects against any other source of stale/hallucinated IDs
            (manually-edited domain configs, cache restoration, etc).
            """
            load_asvs_levels()
            kept = []
            dropped_unknown = []
            dropped_higher_level = []
            for s in sections:
                if s not in asvs_level_cache:
                    dropped_unknown.append(s)
                    continue
                if level and asvs_level_cache[s] > max_level_num:
                    dropped_higher_level.append(s)
                    continue
                kept.append(s)
            if dropped_unknown:
                print(f"    WARNING: dropping {len(dropped_unknown)} unknown section ID(s) not in ASVS data store: {dropped_unknown[:5]}{'...' if len(dropped_unknown) > 5 else ''}", flush=True)
            return kept

        # =============================================================
        # Step 1: Download source code (or use cached data)
        # =============================================================
        if clear_cache:
            print(f"{'='*60}\nStep 1: Downloading source code\n  Source: {source_repo}\n{'='*60}", flush=True)
            await _mark("1 download")

            # clearCache=true should mean "wipe everything for this
            # repo/subdir so the run is genuinely from scratch", not
            # just "redownload source code". Until this loop existed,
            # the flag only gated the download step; audit-cache,
            # bundle-cache, and per-commit reports survived across
            # runs. That meant prompt changes silently kept returning
            # the previous run's findings for any cache-hit section.
            #
            # Scope of the wipe:
            #
            # CLEARED (anything derived from this source for this
            # commit):
            #   - files:{source}                        (source code)
            #   - audit-cache:relevance:asvs-*-{src}    (per-section
            #   - audit-cache:analysis:asvs-*-{src}      Haiku/Opus
            #   - audit-cache:relevance:bundle-*-{src}   audit cache)
            #   - audit-cache:analysis:bundle-*-{src}
            #   - audit-reports:{output_directory}      (per-section reports)
            #   - audit-reports-filtered:{output_dir}   (filter outputs)
            #
            # PRESERVED (intentionally, with reasoning):
            #   - audit-cache:inventory:v2 — keyed by the file-set
            #     hash; naturally invalidates if files change.
            #   - relevance-filter-cache:{owner_repo_root} — owner_repo_root
            #     can span multiple audited subdirs (e.g. apache/airflow
            #     covers airflow-core, airflow-task-sdk, ...); wiping
            #     here would over-wipe peer subdirs. The cache is
            #     content-keyed by profile_hash and batch_hash, so it
            #     self-invalidates on real changes.
            #   - consolidation:* / extraction:* — keyed by the PUSH
            #     repo (e.g. your-org/scan-reports), shared across
            #     audits. Content-hashed internally.
            #   - audit_guidance:* — uploaded guidance, not derived
            #     state. Survives runs by design.
            try:
                all_ns = data_store.list_namespaces() or []
            except Exception as e:
                all_ns = []
                print(f"  WARNING: could not enumerate namespaces "
                      f"({type(e).__name__}: {e}); proceeding with "
                      f"download only (downstream caches may be stale)",
                      flush=True)

            def _owned_by_this_run(ns_name):
                if ns_name == code_namespace:
                    return True
                if ns_name == f"audit-reports:{output_directory}":
                    return True
                if ns_name == f"audit-reports-filtered:{output_directory}":
                    return True
                if ns_name in (f"audit-reports-structured:{output_directory}",
                               f"relevance-filter-reports:{output_directory}"):
                    return True
                # Audit/bundle caches embed the source namespace string
                # literally in their namespace name (asvs_audit/bundle:
                # `audit-cache:{relevance,analysis}:{prefix}` where
                # prefix is asvs-{section}-{namespaces} or bundle-{...}).
                if ns_name.startswith("audit-cache:relevance:") or ns_name.startswith("audit-cache:analysis:"):
                    if code_namespace in ns_name:
                        # Analysis caches are content-keyed (batch files +
                        # prompt + inventory) and may be kept; relevance
                        # caches are not, and are always cleared.
                        if KEEP_ANALYSIS_CACHE and ns_name.startswith("audit-cache:analysis:"):
                            return False
                        return True
                return False

            to_clear = [ns for ns in all_ns if _owned_by_this_run(ns)]
            if KEEP_ANALYSIS_CACHE:
                _kept = [ns for ns in all_ns if ns.startswith("audit-cache:analysis:")
                         and code_namespace in ns]
                print(f"  ASVS_KEEP_ANALYSIS_CACHE: keeping {len(_kept)} analysis cache "
                      f"namespace(s) (content-keyed)", flush=True)
            if to_clear:
                print(f"  clearCache=true: wiping {len(to_clear)} "
                      f"namespace(s) for {code_namespace}", flush=True)
                total_keys = 0
                for ns_name in to_clear:
                    try:
                        ns = data_store.use_namespace(ns_name)
                        # clear() ships one bulk delete regardless of key
                        # count. Previously this looped delete() per key
                        # at ~3 HTTP calls each, which on a cache-heavy
                        # namespace (analysis_cache, consolidation_cache)
                        # could be thousands of sequential CouchDB calls
                        # blocking the worker for tens of seconds.
                        deleted = ns.clear()
                        total_keys += deleted
                        print(f"    {ns_name}: cleared {deleted} key(s)", flush=True)
                    except Exception as e:
                        print(f"    {ns_name}: clear failed: "
                              f"{type(e).__name__}: {e}", flush=True)
                print(f"  Cleared {total_keys} keys across "
                      f"{len(to_clear)} namespace(s)", flush=True)
            else:
                print(f"  clearCache=true: no existing namespaces to "
                      f"wipe for {code_namespace}", flush=True)

            download_input = download_source
            if source_token:
                download_input += f"\n{source_token}"
            # ref line is parsed by asvs_download_repo; absent line means use
            # the repo default. "commit: SHA" and "branch: NAME" are prefixed
            # so they cannot collide with the repo or token line shapes -- a
            # bare 40-character SHA would otherwise be read as a token.
            if commit:
                download_input += f"\ncommit: {commit}"
            elif branch:
                download_input += f"\nbranch: {branch}"

            try:
                download_result = await gofannon_client.call(
                    agent_name="asvs_download_repo",
                    input_dict={"inputText": download_input},
                )
                download_output = download_result.get("outputText", "")
                print(f"  {download_output}", flush=True)
            except Exception as e:
                return {"outputText": f"Download failed: {e}"}
        else:
            print(f"{'='*60}\nStep 1: SKIPPED (clearCache=false)\n  Using existing data in namespace: {code_namespace}\n{'='*60}", flush=True)
            await _mark("1 download (skipped)")
            # Sanity check: don't silently proceed against an empty namespace
            try:
                files_ns = data_store.use_namespace(code_namespace)
                existing_keys = files_ns.list_keys() or []
                if not existing_keys:
                    return {"outputText": (
                        f"Error: clearCache=false but namespace '{code_namespace}' is empty. "
                        f"Either set clearCache=true to download fresh, or run asvs_download_repo "
                        f"manually first to populate the namespace."
                    )}
                print(f"  Namespace '{code_namespace}' has {len(existing_keys)} cached keys", flush=True)
            except Exception as e:
                return {"outputText": (
                    f"Error: clearCache=false but couldn't read namespace '{code_namespace}': {e}. "
                    f"Either set clearCache=true to download fresh, or check the namespace name."
                )}

        # =============================================================
        # Multi-component branch (opt-in via MULTI_COMPONENT_MODE)
        # =============================================================
        # When enabled, decompose the downloaded repo into components and
        # run a per-component pipeline, then aggregate. The single-namespace
        # flow below is left entirely intact for the default (false) case.
        #
        # Helpers are defined INSIDE run() so they close over the
        # Governor-injected globals (data_store, gofannon_client) that are
        # not available at module scope in this runtime.
        def _materialize_subnamespace(repo, component, all_components):
            """Copy a component's files into its sub-namespace, excluding
            nested components, using one bulk write. Idempotent (skips if
            already populated, for resume)."""
            primary_ns_name = f"files:{repo}"
            sub_ns_name = component["subnamespace"]
            if primary_ns_name == sub_ns_name:
                return  # single-component repo; sub == primary
            primary_ns = data_store.use_namespace(primary_ns_name)
            sub_ns = data_store.use_namespace(sub_ns_name)
            if sub_ns.list_keys():
                print(f"  [materialize] {sub_ns_name} already populated, skipping", flush=True)
                return
            root = component["root"]
            prefix = root + "/" if root else ""
            # Nested roots computed from the FULL manifest so a parent does
            # not absorb a child's files.
            nested_roots = [
                c["root"] for c in all_components
                if c["root"] != root and (root == "" or c["root"].startswith(prefix))
            ]
            batch = {}
            for key in primary_ns.list_keys():
                if root and not (key == root or key.startswith(prefix)):
                    continue
                if any(key == nr or key.startswith(nr + "/") for nr in nested_roots):
                    continue
                batch[key] = primary_ns.get(key)
            copied = sub_ns.set_many(batch) if batch else 0
            print(f"  [materialize] {sub_ns_name}: {copied}/{len(batch)} files", flush=True)

        async def _component_pipeline_call(component, base_input):
            """Run discover -> (audit/bundle implied) -> filter -> consolidate
            for one component against its sub-namespace. Returns the
            component result record used by aggregation. The downstream
            agents already accept a primary_namespace, so the component
            flow reuses them unchanged, just scoped to the sub-namespace."""
            sub_ns = component["subnamespace"]
            name = component["name"]
            print(f"[{name}] pipeline starting (namespace={sub_ns})", flush=True)
            component_input = {**base_input, "primary_namespace": sub_ns}
            # Discovery scoped to the component.
            await gofannon_client.call(
                agent_name="asvs_discover",
                input_dict={**component_input, "scope": "component"},
            )
            # Consolidate scoped to the component. (The audit/bundle and
            # filter phases run via the same single-namespace path the
            # orchestrator already drives; in this opt-in scaffold they are
            # invoked by the existing flow against primary_namespace=sub_ns.)
            consolidate_resp = await gofannon_client.call(
                agent_name="asvs_consolidate",
                input_dict={**component_input, "component_name": name},
            )
            return {
                "component": name,
                "namespace": sub_ns,
                "consolidated_report_uri": consolidate_resp.get("outputText"),
            }

        async def _run_multi_component(repo, gofannon_client, run_id, base_input,
                                       max_component_concurrency):
            # Phase A: detect components
            print(f"[orchestrate] component detection on {repo}", flush=True)
            comp_resp = await gofannon_client.call(
                agent_name="asvs_components",
                input_dict={"inputText": json.dumps({"repo": repo})},
            )
            manifest = json.loads(comp_resp["outputText"])
            if "error" in manifest:
                return {"error": f"component detection failed: {manifest['error']}"}
            components = manifest.get("components", [])
            if not components:
                return {"error": "no components detected"}
            print(f"[orchestrate] {len(components)} component(s); concurrency "
                  f"{max_component_concurrency}", flush=True)

            # Phase B: materialize sub-namespaces
            for component in components:
                _materialize_subnamespace(repo, component, components)

            # Phase C: per-component pipelines under the job-runner agent.
            #
            # Governor has no importable modules, so the job runner is an
            # AGENT (asvs_job_runner) that owns the persistent job-state
            # table and answers claim/complete/fail/summary. The execution
            # closures (_component_pipeline_call) cannot cross an agent-call
            # boundary, so the concurrency loop lives HERE: this orchestrator
            # holds the semaphore, runs each component's pipeline, and calls
            # the job-runner agent to decide whether to run/skip and to
            # record outcomes. Deadlock-safe: the backoff sleep happens
            # OUTSIDE the semaphore (a backing-off job never holds a slot),
            # and there is no recursion.
            async def _runner_call(op, **fields):
                resp = await gofannon_client.call(
                    agent_name="asvs_job_runner",
                    input_dict={"inputText": json.dumps(
                        {"op": op, "run_id": run_id, **fields})},
                )
                return json.loads(resp["outputText"])

            # Reset any orphaned RUNNING jobs from a prior crashed run.
            await _runner_call("init")

            sem = asyncio.Semaphore(max_component_concurrency)
            max_attempts = 3

            async def _drive_component(component):
                name = component["name"]
                phase = "component"
                while True:
                    claim = await _runner_call(
                        "claim", component=name, phase=phase)
                    decision = claim.get("decision")
                    if decision == "skipped-done":
                        return {"component": name,
                                "status": "skipped-done",
                                "output_uri": claim.get("output_uri")}
                    if decision == "skipped-fatal":
                        return {"component": name,
                                "status": "skipped-fatal",
                                "error": claim.get("error")}
                    # decision == "run": execute under the concurrency gate.
                    try:
                        async with sem:
                            result = await _component_pipeline_call(
                                component, base_input)
                        output_uri = (result.get("consolidated_report_uri")
                                      if isinstance(result, dict) else None)
                        await _runner_call(
                            "complete", component=name, phase=phase,
                            output_uri=output_uri)
                        return result
                    except Exception as e:
                        err_type = type(e).__name__
                        err_msg = str(e) or "(no message)"
                        fail = await _runner_call(
                            "fail", component=name, phase=phase,
                            error=f"{err_type}: {err_msg}",
                            is_rate_limit=("RateLimitError" in err_type
                                           or "429" in err_msg),
                            is_timeout=("Timeout" in err_type),
                            max_attempts=max_attempts)
                        if fail.get("decision") == "retry":
                            # Back off WITHOUT holding the semaphore slot,
                            # then loop to re-claim.
                            await asyncio.sleep(fail.get("backoff_seconds", 0))
                            continue
                        return {"component": name, "status": "failed-fatal",
                                "error": err_msg}

            component_results = await asyncio.gather(
                *[_drive_component(c) for c in components],
                return_exceptions=False,
            )

            # Log the final state snapshot from the runner agent.
            summary = await _runner_call("summary")
            print(f"[orchestrate] job-runner summary: "
                  f"{json.dumps(summary.get('by_status', {}))}", flush=True)

            # Phase D: cross-component aggregation
            print(f"[orchestrate] cross-component aggregation", flush=True)
            agg_resp = await gofannon_client.call(
                agent_name="asvs_aggregate",
                input_dict={"inputText": json.dumps(
                    {"repo": repo, "component_results": component_results},
                    default=str)},
            )

            return {
                "status": "ok",
                "components_audited": len(components),
                "component_results": component_results,
                "aggregate_findings": agg_resp.get("outputText"),
            }

        if MULTI_COMPONENT_MODE:
            mc_result = await _run_multi_component(
                repo=code_namespace.replace("files:", "", 1),
                gofannon_client=gofannon_client,
                run_id=input_dict.get("runId") or f"{source_repo}:{output_directory}",
                base_input=input_dict,
                max_component_concurrency=MAX_COMPONENT_CONCURRENCY,
            )
            # A short summary, as for a single-component run: each component's
            # consolidate output and the aggregate findings are in the data
            # store and GitHub, not in the run record.
            _mc_lines = [f"ASVS multi-component scan of {source_repo}: "
                         f"{mc_result.get('components_audited', 0)} component(s)"]
            for _c in mc_result.get("component_results") or []:
                if isinstance(_c, dict):
                    _mc_lines.append(f"  - {_c.get('component')}: {_c.get('status') or 'done'}"
                                     + (f" ({str(_c.get('error'))[:200]})" if _c.get("error") else ""))
            try:
                _agg = json.loads(mc_result.get("aggregate_findings") or "{}")
                _mc_lines.append(f"Cross-component findings: {len(_agg.get('aggregates') or [])}"
                                 if "error" not in _agg else f"Aggregation failed: {str(_agg['error'])[:200]}")
            except Exception:
                _mc_lines.append("Cross-component findings: (unreadable aggregate output)")
            _mc_lines.append(f"Report: {output_repo}/{output_directory}/")
            return {"outputText": "\n".join(_mc_lines)}

        # T12: estimate LOC from download output to decide whether to skip discovery.
        #
        # T12 originated as an L1 optimization: small repos with ~70
        # sections gain little from discovery and the discovery LLM call
        # adds 30-60s of latency for marginal benefit. But at L3 with
        # ~345 sections, discovery's output isn't optional — it's the
        # *only* thing producing domain groupings small enough for the
        # consolidate phase to fit in Sonnet's context window. Without
        # discovery at L3 the orchestrator falls back to a single "all"
        # bucket of 345 sections → ContextWindowExceededError.
        #
        # So T12 only fires when:
        #   1. The user did not explicitly request discovery (or did but
        #      the section count is low enough to safely skip), AND
        #   2. The repo is below the LOC threshold, AND
        #   3. Section count is below the chapter-grouping threshold
        #
        # If discover=true was passed, we respect that intent regardless
        # of repo size. The user knows they need the grouping output.
        estimated_loc = _estimate_loc_from_namespace(code_namespace)
        # Compute expected section count up front so we can use it in T12
        try:
            asvs_ns_check = data_store.use_namespace("asvs")
            _all_keys = asvs_ns_check.list_keys() or []
            _req_keys = [k for k in _all_keys if k.startswith("asvs:requirements:")]
            _all_sections_for_check = [rk.replace("asvs:requirements:", "") for rk in _req_keys]
            # Apply level filter to estimate the post-filter count
            load_asvs_levels()
            expected_section_count = sum(
                1 for s in _all_sections_for_check
                if asvs_level_cache.get(s, 99) <= max_level_num
            )
        except Exception:
            expected_section_count = 999  # err on the side of NOT skipping

        # Without the ASVS requirements there is nothing to audit, and every
        # later step fails in a way that points elsewhere ("No ASVS sections
        # match level L3"). A workload run reads the data store as its project
        # (project:<name>), which does not see a user's own `asvs` namespace.
        load_asvs_levels()
        if not asvs_level_cache:
            return {"outputText": (
                "No ASVS requirements found: the `asvs` data-store namespace is empty or not "
                "visible to this run. A workload run reads the data store as its project "
                "(project:<name>), not as the user who started it, so the requirements -- and "
                "any supplementalData namespaces -- must be available to the project. Nothing "
                "was audited.")}

        DISCOVERY_REQUIRED_SECTION_THRESHOLD = 100
        # Skip discovery only if all three conditions hold
        skip_discovery = (
            estimated_loc < TINY_REPO_LOC_THRESHOLD
            and expected_section_count < DISCOVERY_REQUIRED_SECTION_THRESHOLD
        )
        if skip_discovery and discover:
            print(f"  Repo is small ({estimated_loc} LOC < {TINY_REPO_LOC_THRESHOLD}) "
                  f"and section count is low ({expected_section_count} < "
                  f"{DISCOVERY_REQUIRED_SECTION_THRESHOLD}); skipping discovery (T12)", flush=True)
        elif (
            estimated_loc < TINY_REPO_LOC_THRESHOLD
            and expected_section_count >= DISCOVERY_REQUIRED_SECTION_THRESHOLD
            and discover
        ):
            print(f"  Repo is small ({estimated_loc} LOC) but section count is high "
                  f"({expected_section_count} sections at level {level or 'all'}); "
                  f"running discovery to produce domain groups for consolidation", flush=True)

        # =============================================================
        # =============================================================
        # Step 1.5: Security Profile synthesis (EARLY)
        # =============================================================
        # Synthesize the project's security posture ONCE, before analysis, so
        # discover/bundle/audit can use it as context and the relevance filter
        # reuses it as the drop authority (instead of building it dead-last).
        # Parallel to — but separate from — the audit-guidance pipeline. Stores
        # to security_profile:{owner/repo}; that namespace is threaded to the
        # analysis agents and the filter below. Non-fatal: if it fails, the
        # filter falls back to building the profile itself, as before.
        security_profile_ns_name = ""
        security_profile_sources_line = ""
        try:
            print(f"\n{'='*60}\nStep 1.5: Security profile synthesis\n{'='*60}", flush=True)
            await _mark("1.5 security profile")
            _sp_lines = [
                f"owner_repo: {source_repo}",
                f"source_namespace: {code_namespace}",
                f"reports_namespace: {reports_namespace}",
                f"output_directory: {output_directory}",
                f"source_id: {source_id}",
            ]
            _sp_pat = output_token or source_token
            if _sp_pat:
                _sp_lines.append(f"pat: {_sp_pat}")
            if security_model_url:
                _sp_lines.append(f"security_model_url: {security_model_url}")
            _sp_result = await gofannon_client.call(
                agent_name="asvs_security_profile",
                input_dict={"inputText": "\n".join(_sp_lines)},
            )
            _sp_out = _sp_result.get("outputText", "") if isinstance(_sp_result, dict) else ""
            print(_sp_out, flush=True)
            if not _sp_out.startswith("Error:"):
                for _l in _sp_out.splitlines():
                    if _l.startswith("security_profile_namespace:"):
                        security_profile_ns_name = _l.split(":", 1)[1].strip()
                    elif _l.startswith("security_profile_sources:"):
                        security_profile_sources_line = _l.split(":", 1)[1].strip()
            if security_profile_ns_name:
                print(f"  Security profile ready in {security_profile_ns_name}; "
                      f"analysis agents + filter will consume it.", flush=True)
            else:
                print(f"  Security profile step returned no namespace; filter will "
                      f"build the profile itself (fallback).", flush=True)
        except Exception as e:
            print(f"  Security profile synthesis raised ({type(e).__name__}: {e}); "
                  f"continuing — filter will build the profile itself.", flush=True)

        # Step 2: Discovery (or fast-path for tiny repos)
        # =============================================================
        false_positive_guidance = []
        domain_groups = {}

        if discover and not skip_discovery:
            print(f"\n{'='*60}\nStep 2: Discovering codebase architecture\n{'='*60}", flush=True)
            await _mark("2 discovery")
            # Discovery snapshots, keyed by repo, commit and level. Saved after
            # every successful discovery; reused only with ASVS_REUSE_DISCOVERY
            # and only for a resolved commit (never "latest").
            _snap_ok = bool(commit_hash) and commit_hash != "latest"
            _snap_key = f"{commit_hash}:{level or 'all'}"
            try:
                _snap_ns = data_store.use_namespace(f"discovery-snapshots:{source_repo}")
            except Exception:
                _snap_ns, _snap_ok = None, False
            _reused = None

            # A discovery that assigned no ASVS section is not worth keeping.
            # release-app, 2026-12-11: a workload run could not
            # read the `asvs` namespace, discovery assigned 0 sections to its
            # 8 domains, and that result was saved; the next run, with the
            # requirements readable, reused it and stopped with "No ASVS
            # sections match level L3".
            def _assigns_sections(_pc):
                return any((p or {}).get("asvs_sections") for p in (_pc or {}).get("passes") or [])

            if REUSE_DISCOVERY:
                if _snap_ok:
                    try:
                        _snap = _snap_ns.get(_snap_key)
                    except Exception:
                        _snap = None
                    if isinstance(_snap, dict) and _snap.get("passes") and not _assigns_sections(_snap):
                        print(f"  ASVS_REUSE_DISCOVERY: saved discovery for {source_repo}@"
                              f"{commit_hash} assigns no ASVS sections; ignoring it and "
                              f"running discover", flush=True)
                    elif isinstance(_snap, dict) and _snap.get("passes"):
                        _reused = _snap
                        print(f"  ASVS_REUSE_DISCOVERY: reusing discovery for {source_repo}@"
                              f"{commit_hash} (level {level or 'all'}, saved "
                              f"{_snap.get('_saved_at', '?')}); discover not run", flush=True)
                    else:
                        print(f"  ASVS_REUSE_DISCOVERY: no saved discovery for {source_repo}@"
                              f"{commit_hash} (level {level or 'all'}); running discover", flush=True)
                else:
                    print("  ASVS_REUSE_DISCOVERY: commit unresolved; running discover", flush=True)
            try:
                if _reused is not None:
                    discovery_result = {"outputText": json.dumps(_reused)}
                else:
                    discovery_result = await gofannon_client.call(
                        agent_name="asvs_discover",
                        input_dict={
                            "inputNamespace": ",".join(namespaces),
                            # Pass level so discover pre-filters ASVS sections.
                            # Without this, discover classifies all ~345
                            # sections even when the run is L1 (~130 sections),
                            # wasting a Sonnet call and producing misleading
                            # "343/345 sections assigned" log lines.
                            "level": level,
                            # Security posture (context, not blinders). Parallel to
                            # audit guidance; separate namespace.
                            "security_profile_namespaces": security_profile_ns_name,
                        },
                    )
                pass_config = json.loads(discovery_result.get("outputText", "{}"))
                if "error" in pass_config:
                    return {"outputText": f"Discovery failed: {pass_config['error']}"}
                if _reused is None and _snap_ok and _assigns_sections(pass_config):
                    try:
                        from datetime import datetime as _dt, timezone as _tz
                        _snap_ns.set(_snap_key, {**pass_config,
                                                 "_saved_at": _dt.now(_tz.utc).isoformat(timespec="seconds")})
                    except Exception as _e:
                        print(f"  WARNING: could not save discovery snapshot ({type(_e).__name__}: {_e})",
                              flush=True)
                passes = pass_config.get("passes", [])
                false_positive_guidance = pass_config.get("false_positive_guidance", [])
                domain_groups = pass_config.get("domain_groups", {})
                print(f"  Discovery complete: {len(passes)} passes", flush=True)
            except Exception as e:
                return {"outputText": f"Discovery agent failed: {e}"}
        else:
            # T12 fast-path or no-discover mode: build a single all-sections pass
            print(f"\n{'='*60}\nStep 2: Single-pass mode (no discovery)\n{'='*60}", flush=True)
            await _mark("2 single-pass")
            try:
                asvs_ns = data_store.use_namespace("asvs")
                all_keys = asvs_ns.list_keys()
                req_keys = [k for k in all_keys if k.startswith("asvs:requirements:")]
                all_sections = sorted([rk.replace("asvs:requirements:", "") for rk in req_keys])
            except Exception as e:
                return {"outputText": f"Could not load ASVS sections: {e}"}
            passes = [{
                "name": "all",
                "description": "Single-pass audit of all sections (no discovery)",
                "asvs_sections": all_sections,
                "files": [],
                "domain_context": "",
                "estimated_lines": estimated_loc,
            }]
            # Domain grouping for the consolidate phase. With a single
            # "all" bucket, consolidate sends every per-section report to
            # one Sonnet call — fine for L1 (~70 sections) but blows past
            # the 200k context window at L3 (~345 sections, ~400 findings).
            #
            # When discovery is skipped, fall back to ASVS chapter-based
            # grouping (1.x, 2.x, ..., 16.x). This produces ~16 buckets
            # of ~22 sections each at L3, well within Sonnet's context,
            # without needing discovery to run. The audit phase still
            # uses the single "all" pass for batching efficiency; only
            # consolidate sees the chapter split.
            CHAPTER_GROUP_THRESHOLD = 100  # sections
            if len(all_sections) >= CHAPTER_GROUP_THRESHOLD:
                domain_groups = {}
                for section in all_sections:
                    ch_num = section.split(".")[0]
                    ch_name = f"ch{ch_num.zfill(2)}"
                    domain_groups.setdefault(ch_name, []).append(section)
                print(f"  Many sections ({len(all_sections)}); using chapter-based "
                      f"domain grouping for consolidation: {len(domain_groups)} chapters",
                      flush=True)
            else:
                domain_groups = {"all": all_sections}

        # Filter passes by level
        for pass_def in passes:
            pass_def["asvs_sections"] = filter_sections_by_level(pass_def.get("asvs_sections", []))
        passes = [p for p in passes if p.get("asvs_sections")]

        if level:
            for dn in list(domain_groups.keys()):
                domain_groups[dn] = filter_sections_by_level(domain_groups[dn])
            domain_groups = {k: v for k, v in domain_groups.items() if v}

        total_sections = sum(len(p.get("asvs_sections", [])) for p in passes)
        print(f"  After level filter ({level or 'all'}): {total_sections} sections, {len(passes)} passes", flush=True)

        if not passes:
            return {"outputText": f"No ASVS sections match level {level}."}

        # Cover any sections discovery didn't assign
        if discover and not skip_discovery:
            load_asvs_levels()
            all_level_sections = [s for s, lv in asvs_level_cache.items() if lv <= max_level_num]
            covered_sections = set()
            for p in passes:
                covered_sections.update(p.get("asvs_sections", []))
            uncovered = sorted([s for s in all_level_sections if s not in covered_sections])
            if uncovered:
                # ASVS_UNASSIGNED_SECTIONS: where a section goes that discovery
                # gave to no domain.
                #   domain  (default) -> the domain that already audits most of
                #             the section's chapter; with none, the one owning
                #             most of chapter 15 (architecture); with none, the
                #             one listing the most files. The section is added
                #             at the end of that domain's list, so it is audited
                #             in a bundle with the domain's own file selection,
                #             batch cap, central controls and source check.
                #   chapter -> one "chapter pass" per chapter with no file list
                #             (the behaviour before this setting). Such a pass
                #             reads the whole source, tests included, through the
                #             single-section agent: on a 17k-file gateway (17k files) the
                #             two sections it handled made 801 of the run's
                #             1,415 HEAVY calls and 14 of its 24.7 hours, for
                #             one finding.
                _un_mode = (os.environ.get("ASVS_UNASSIGNED_SECTIONS") or "domain").strip().lower()
                if _un_mode not in ("domain", "chapter"):
                    print(f"  ASVS_UNASSIGNED_SECTIONS={_un_mode!r} not recognised; using 'domain'",
                          flush=True)
                    _un_mode = "domain"
                _hosts = [p for p in passes if p.get("files") and p.get("asvs_sections")]

                def _un_host(section):
                    def _owned(p, ch):
                        return sum(1 for s in p.get("asvs_sections", [])
                                   if s.split(".")[0] == ch)
                    ch = section.split(".")[0]
                    for want in (ch, "15"):
                        best = max(_hosts, key=lambda p: (_owned(p, want), len(p.get("files") or [])))
                        if _owned(best, want):
                            return best, (f"audits most of chapter {want}")
                    return (max(_hosts, key=lambda p: len(p.get("files") or [])),
                            "lists the most files")

                chapter_groups = {}
                if _un_mode == "domain" and _hosts:
                    # Decide every host before adding any, so one unassigned
                    # section does not pull the next into the same domain.
                    _placed = [(section,) + _un_host(section) for section in uncovered]
                    for section, _host, _why in _placed:
                        _hn = _host.get("name", "unknown")
                        _host["asvs_sections"] = list(_host.get("asvs_sections", [])) + [section]
                        if section not in domain_groups.setdefault(_hn, []):
                            domain_groups[_hn].append(section)
                    print(f"  {len(uncovered)} section(s) not assigned by discovery: added to "
                          f"the domain that fits best (ASVS_UNASSIGNED_SECTIONS=domain)", flush=True)
                    for section, _host, _why in _placed:
                        print(f"    {section} -> {_host.get('name', 'unknown')} ({_why})", flush=True)
                else:
                    if _un_mode == "domain":
                        print("  ASVS_UNASSIGNED_SECTIONS=domain: no domain lists files; "
                              "falling back to chapter passes", flush=True)
                    for section in uncovered:
                        ch_num = section.split(".")[0]
                        ch_name = f"ch{ch_num.zfill(2)}_general"
                        chapter_groups.setdefault(ch_name, []).append(section)
                    print(f"  {len(uncovered)} sections not assigned by discovery — adding {len(chapter_groups)} chapter passes", flush=True)
                    print("  NOTE: a chapter pass reads the whole source, tests included, "
                          "one section at a time; on a large repository this can take "
                          "longer than the rest of the run", flush=True)
                for ch_name, ch_sections in sorted(chapter_groups.items()):
                    passes.append({
                        "name": ch_name,
                        "description": f"ASVS chapter {ch_name.split('_')[0]} sections not assigned to a specific domain",
                        "asvs_sections": ch_sections,
                        "files": [],
                        "domain_context": "",
                        "estimated_lines": 0,
                    })
                    domain_groups[ch_name] = ch_sections
                total_sections = sum(len(p.get("asvs_sections", [])) for p in passes)
                print(f"  Total sections now: {total_sections}", flush=True)

            # Coverage check: confirm every L3 control appears in at least
            # one pass. The step above (ASVS_UNASSIGNED_SECTIONS) is supposed to
            # guarantee this; the check verifies it explicitly and warns
            # loudly if the asvs_level_cache itself is incomplete (which
            # would silently reduce coverage without this check).
            final_covered = set()
            for p in passes:
                final_covered.update(p.get("asvs_sections", []))
            all_set = set(all_level_sections)
            still_uncovered = sorted(all_set - final_covered)
            print(
                f"  Unique L{max_level_num} controls covered: "
                f"{len(final_covered & all_set)} / {len(all_set)} "
                f"(controls in ASVS data store at level <= L{max_level_num})",
                flush=True,
            )
            if still_uncovered:
                print(
                    f"  WARNING: {len(still_uncovered)} L{max_level_num} "
                    f"control(s) still uncovered after the unassigned-section "
                    f"fallback: {still_uncovered[:10]}"
                    f"{'...' if len(still_uncovered) > 10 else ''}",
                    flush=True,
                )

        # =============================================================
        # Step 2.4: Discovery coverage (ASVS_DISCOVERY_COVERAGE)
        # =============================================================
        # Discovery shortlists the files each domain reads; on a 1,000-file Java project
        # that was 157 of ~1,000 source files, and a file on no shortlist is
        # read only by the chapter passes, for their few sections. This step
        # finds every source file no domain lists and gives it to the domain
        # it belongs with, so that domain's bundles can pick it. Each bundle
        # still selects the files it reads, so this widens the choice rather
        # than putting every file in every prompt.
        #   code      -> the domain whose files it imports or that import it;
        #                else the domain with most files in its directory, or
        #                in a parent directory (up to 3 levels up); else the
        #                domain owning most of ASVS chapter 15 (architecture)
        #   templates -> the domains owning most of chapters 1 (encoding) and
        #                3 (web frontend), plus the directory rule
        #   config    -> the domain owning most of chapter 13 (configuration),
        #                plus the directory rule
        # Done here and not in discover, so a reused discovery snapshot gets it
        # too, and the snapshot itself stays as discover wrote it.
        # ASVS_DISCOVERY_COVERAGE: assign (default) | report (log what is
        # missing, change nothing) | off.
        def _discovery_coverage(passes, paths, get_many, mode):
            import fnmatch
            import posixpath

            code_ext = {"java", "kt", "kts", "scala", "groovy", "py", "rb", "go", "rs",
                        "c", "cc", "cpp", "h", "hpp", "cs", "php", "js", "mjs", "cjs",
                        "ts", "tsx", "jsx", "swift", "m", "sh", "bash", "ps1", "pl",
                        "lua", "sql"}
            tmpl_ext = {"vm", "jsp", "jspf", "jspx", "ftl", "tag", "tld", "html", "htm",
                        "xhtml", "xsl", "xslt", "mustache", "hbs", "ejs", "erb", "twig",
                        "vue", "svelte"}
            conf_ext = {"xml", "properties", "yml", "yaml", "conf", "ini", "toml", "cfg",
                        "json"}
            conf_names = {"dockerfile", "web.xml", "htaccess", ".htaccess"}
            skip_dirs = {"node_modules", "vendor", "third_party", "third-party", "dist",
                         "build", "out", "target", "__pycache__", "coverage", ".git",
                         "venv", ".venv", ".idea", ".vscode", ".github"}

            # Code that does not run in a deployment: benchmarks, examples and
            # test fixtures. On a Python serving repo the files left unread by the
            # batch cap were mostly benchmarks/kernels; nothing there is
            # reachable by an attacker. Files discovery listed itself are
            # still audited; this only stops coverage adding more.
            # ASVS_SKIP_DIRS: comma-separated folder names (replaces the
            # default); "none" skips nothing extra.
            _skip_env = (os.environ.get("ASVS_SKIP_DIRS") or
                         "benchmarks,benchmark,examples,example,fixtures,__fixtures__").strip()
            skip_dirs = skip_dirs | ({d.strip().strip("/").lower() for d in _skip_env.split(",")
                                      if d.strip()} if _skip_env.lower() != "none" else set())

            def kind(path):
                pl = path.lower()
                parts = pl.split("/")
                name = parts[-1]
                if any(d in skip_dirs for d in parts[:-1]):
                    return None
                if (re.search(r"(^|/)(tests?|testing|src/test|it|e2e)/", pl)
                        or name.startswith("test_")
                        or re.search(r"_test\.\w+$|\.spec\.\w+$|\.test\.\w+$", name)
                        or re.search(r"(Test|Tests|IT|TestCase)\.(java|kt|scala|groovy)$", path)):
                    return None                                  # tests
                if pl.endswith(".pyi") or re.search(r"(^|/)(docs?|typestubs)/", pl):
                    return None                                  # docs, stubs
                if re.search(r"\.min\.\w+$|\.bundle\.\w+$|-lock\.\w+$|\.lock$", name):
                    return None
                # Translations: messages_fr.properties, ApplicationResources_zh_CN.properties
                if re.search(r"_[a-z]{2,3}(_[A-Z]{2})?\.properties$", path.rsplit("/", 1)[-1]):
                    return None
                ext = name.rsplit(".", 1)[-1] if "." in name else ""
                if ext in code_ext:
                    return "code"
                if ext in tmpl_ext:
                    return "template"
                if ext in conf_ext or name in conf_names:
                    return "config"
                return None

            def esc(p):
                return re.sub(r"([\[\]*?])", r"[\1]", p)

            kinds = {p: k for p in paths for k in [kind(p)] if k}
            auditable = sorted(kinds)
            # Passes with an empty file list already read every file (the
            # bundle loads the whole namespace and selects), so they neither
            # count as covering a file nor receive one: adding a file would
            # narrow them to that file.
            listed = [p for p in passes if p.get("files")]
            owner = {}                                   # path -> {pass names}
            for p in listed:
                pats = [str(x) for x in p.get("files") or []]
                for f in auditable:
                    if any(fnmatch.fnmatch(f, pat) for pat in pats):
                        owner.setdefault(f, set()).add(p["name"])
            uncovered = [f for f in auditable if f not in owner]
            before = len(auditable) - len(uncovered)
            result = {"mode": mode, "auditable": len(auditable), "before": before,
                      "after": before, "added": {}, "uncovered": uncovered,
                      "files": auditable}
            print(f"  Discovery lists {before} of {len(auditable)} source files "
                  f"({len(paths)} files in the namespace; tests, docs, translations, "
                  f"styles and images left out)", flush=True)
            if not uncovered or not listed:
                return result

            by_kind = {}
            for f in uncovered:
                by_kind[kinds[f]] = by_kind.get(kinds[f], 0) + 1
            top_dirs = {}
            for f in uncovered:
                d = f.rsplit("/", 1)[0] if "/" in f else "."
                top_dirs[d] = top_dirs.get(d, 0) + 1
            print(f"  Not on any domain's list: {len(uncovered)} ("
                  + ", ".join(f"{n} {k}" for k, n in sorted(by_kind.items())) + ")", flush=True)
            for d, n in sorted(top_dirs.items(), key=lambda kv: (-kv[1], kv[0]))[:12]:
                print(f"    {n:4d}  {d}/", flush=True)
            if mode != "assign":
                return result

            # Chapter owners: the listed pass holding most sections of chapter N.
            def chapter_owner(ch):
                best, best_n = None, 0
                for p in listed:
                    n = sum(1 for s in p.get("asvs_sections") or []
                            if str(s).split(".")[0] == str(ch))
                    if n > best_n:
                        best, best_n = p["name"], n
                return best

            # Directory ownership counts from the files discovery listed.
            dir_count = {}                               # dir -> {pass: n}
            for f, names in owner.items():
                parts = f.split("/")[:-1]
                for depth in range(len(parts), -1, -1):
                    d = "/".join(parts[:depth])
                    for n in names:
                        dir_count.setdefault(d, {}).setdefault(n, 0)
                        dir_count[d][n] += 1

            def by_directory(f, levels=3):
                parts = f.split("/")[:-1]
                for up in range(0, levels + 1):
                    if len(parts) - up < 1:
                        break
                    counts = dir_count.get("/".join(parts[:len(parts) - up]))
                    if counts:
                        top = max(counts.values())
                        return sorted(n for n, c in counts.items() if c == top)[:1]
                return []

            # Import links for code: read every code file once.
            code_files = [f for f in auditable if kinds[f] == "code"]
            contents = {}
            for i in range(0, len(code_files), 200):
                chunk = code_files[i:i + 200]
                got = get_many(chunk) or {}
                for k, v in got.items():
                    if isinstance(v, str):
                        contents[k] = v
            java_fq = {}                                 # org.x.Y -> path
            for f in code_files:
                if f.endswith(".java") or f.endswith(".kt") or f.endswith(".scala") \
                        or f.endswith(".groovy"):
                    m = re.search(r"^\s*package\s+([\w.]+)", contents.get(f, ""), re.M)
                    cls = f.rsplit("/", 1)[-1].rsplit(".", 1)[0]
                    if m:
                        java_fq[f"{m.group(1)}.{cls}"] = f
            py_mod = {}                                  # dotted suffix -> {paths}
            for f in code_files:
                if f.endswith(".py"):
                    mod = f[:-3]
                    if mod.endswith("/__init__"):
                        mod = mod[:-9]
                    parts = mod.split("/")
                    for i in range(len(parts)):
                        py_mod.setdefault(".".join(parts[i:]), set()).add(f)
            code_set = set(code_files)

            def imports_of(f):
                text = contents.get(f, "")
                out = set()
                if not text:
                    return out
                if f.rsplit(".", 1)[-1] in ("java", "kt", "scala", "groovy"):
                    for m in re.finditer(r"^\s*import\s+(?:static\s+)?([\w.]+)", text, re.M):
                        name = m.group(1)
                        while name and name not in java_fq and "." in name:
                            name = name.rsplit(".", 1)[0]     # static member, inner class
                        if name in java_fq:
                            out.add(java_fq[name])
                elif f.endswith(".py"):
                    here = f.rsplit("/", 1)[0].replace("/", ".") if "/" in f else ""
                    for m in re.finditer(r"^\s*(?:from\s+(\.*)([\w.]*)\s+import\s+([\w, ]+)"
                                         r"|import\s+([\w.]+))", text, re.M):
                        dots, base, names, plain = m.groups()
                        cands = []
                        if plain:
                            cands = [plain]
                        else:
                            if dots:
                                pkg = here.split(".") if here else []
                                pkg = pkg[:len(pkg) - (len(dots) - 1)] if len(dots) > 1 else pkg
                                base = ".".join([x for x in pkg + ([base] if base else []) if x])
                            cands = [base] + [f"{base}.{n.strip()}" for n in names.split(",") if n.strip()]
                        for c in cands:
                            hits = py_mod.get(c, set())
                            if len(hits) == 1:
                                out |= hits
                else:
                    d = f.rsplit("/", 1)[0] if "/" in f else ""
                    for m in re.finditer(r"""(?:from\s+|require\(\s*|import\(\s*)['"](\.{1,2}/[^'"]+)['"]""", text):
                        base = posixpath.normpath(posixpath.join(d, m.group(1)))
                        for c in (base, base + ".js", base + ".ts", base + ".tsx", base + ".jsx",
                                  base + ".mjs", base + "/index.js", base + "/index.ts"):
                            if c in code_set:
                                out.add(c)
                                break
                out.discard(f)
                return out

            links = {}                                   # path -> {linked paths}
            for f in code_files:
                for g in imports_of(f):
                    links.setdefault(f, set()).add(g)
                    links.setdefault(g, set()).add(f)
            # Hubs (a factory or base class most of the code imports) say
            # nothing about where a file belongs; discover skips them too.
            hub_min = max(20, len(code_files) // 20)
            hubs = {g for g, s in links.items() if len(s) > hub_min}
            links = {f: {g for g in s if g not in hubs} for f, s in links.items()}

            fallback_code = chapter_owner(15) or chapter_owner(2)
            tmpl_owners = [n for n in (chapter_owner(1), chapter_owner(3)) if n]
            conf_owner = chapter_owner(13)
            assign = {}                                  # path -> [pass names]
            how = {"import": 0, "directory": 0, "chapter": 0}
            basis = {}                                   # path -> (rank, -score); lower is stronger
            for f in uncovered:
                k = kinds[f]
                names = []
                if k == "code":
                    score = {}
                    for g in links.get(f, ()):
                        for n in owner.get(g, ()):
                            score[n] = score.get(n, 0) + 1
                    if score:
                        top = max(score.values())
                        names = sorted(n for n, c in score.items() if c == top)[:1]
                        how["import"] += 1
                        basis[f] = (0, -top)
                    else:
                        names = by_directory(f)
                        if names:
                            how["directory"] += 1
                            basis[f] = (1, 0)
                        elif fallback_code:
                            names = [fallback_code]
                            how["chapter"] += 1
                            basis[f] = (2, 0)
                else:
                    first = tmpl_owners if k == "template" else ([conf_owner] if conf_owner else [])
                    names = list(dict.fromkeys(first + by_directory(f)))
                    if first:
                        how["chapter"] += 1
                        basis[f] = (2, 0)
                    elif names:
                        how["directory"] += 1
                        basis[f] = (1, 0)
                if names:
                    assign[f] = names
            # A second round, so code that only imports what was just assigned
            # follows it instead of falling to the chapter owner.
            for f in uncovered:
                if kinds[f] != "code" or f not in assign or assign[f] != [fallback_code]:
                    continue
                score = {}
                for g in links.get(f, ()):
                    for n in assign.get(g, ()):
                        if n != fallback_code:
                            score[n] = score.get(n, 0) + 1
                if score:
                    top = max(score.values())
                    assign[f] = sorted(n for n, c in score.items() if c == top)[:1]
                    how["chapter"] -= 1
                    how["import"] += 1
                    basis[f] = (0, -top)

            # Cap what one domain can gain. On a big repo, directory and
            # chapter matches can pour thousands of files into a single
            # domain, and every bundle in it then scores and audits them all.
            # Each domain keeps its best-evidenced files (imports first, then
            # directory, then chapter) up to the cap; the rest stay on no
            # list and are reported. ASVS_COVERAGE_MAX_ADD: files a domain may
            # gain (default: as many as discovery listed for it, at least
            # 100); 0 = no cap.
            listed_n = {p["name"]: 0 for p in listed}
            for names in owner.values():
                for n in names:
                    listed_n[n] = listed_n.get(n, 0) + 1
            try:
                cap_env = int((os.environ.get("ASVS_COVERAGE_MAX_ADD") or "-1").strip())
            except ValueError:
                cap_env = -1
            capped = {}
            if cap_env != 0:
                per = {}
                for f, names in assign.items():
                    for n in names:
                        per.setdefault(n, []).append(f)
                for n, fs in per.items():
                    cap = cap_env if cap_env > 0 else max(100, listed_n.get(n, 0))
                    if len(fs) <= cap:
                        continue
                    fs.sort(key=lambda f: (basis.get(f, (3, 0)), f))
                    for f in fs[cap:]:
                        assign[f] = [x for x in assign[f] if x != n]
                    capped[n] = (len(fs) - cap, cap)
                assign = {f: ns for f, ns in assign.items() if ns}
                how = {"import": 0, "directory": 0, "chapter": 0}
                for f in assign:
                    how[("import", "directory", "chapter")[basis.get(f, (2, 0))[0]]] += 1

            added = {}
            by_name = {p["name"]: p for p in listed}
            for f in sorted(assign):
                for n in assign[f]:
                    by_name[n]["files"] = list(by_name[n].get("files") or []) + [esc(f)]
                    added[n] = added.get(n, 0) + 1
            result["added"] = added
            result["after"] = before + len(assign)
            result["uncovered"] = [f for f in uncovered if f not in assign]
            print(f"  Assigned {len(assign)} file(s): {how['import']} by imports, "
                  f"{how['directory']} by directory, {how['chapter']} by ASVS chapter", flush=True)
            for n, c in sorted(added.items(), key=lambda kv: (-kv[1], kv[0])):
                print(f"    +{c:4d}  {n}", flush=True)
            for n, (left, cap) in sorted(capped.items(), key=lambda kv: -kv[1][0]):
                print(f"    capped {n} at +{cap}: {left} weaker match(es) left on no list "
                      f"(ASVS_COVERAGE_MAX_ADD)", flush=True)
            result["capped"] = {n: left for n, (left, _c) in capped.items()}
            if result["uncovered"]:
                print(f"  Still on no list: {len(result['uncovered'])} (first: "
                      + ", ".join(result["uncovered"][:5]) + ")", flush=True)
            return result

        _coverage = None
        _cov_mode = (os.environ.get("ASVS_DISCOVERY_COVERAGE") or "assign").strip().lower()
        if _cov_mode not in ("assign", "report", "off"):
            print(f"  ASVS_DISCOVERY_COVERAGE={_cov_mode!r} not understood; using assign", flush=True)
            _cov_mode = "assign"
        if _cov_mode != "off" and discover and not skip_discovery and passes:
            print(f"\n{'='*60}\nStep 2.4: Discovery coverage ({_cov_mode})\n{'='*60}", flush=True)
            await _mark("2.4 coverage")
            try:
                _cov_ns = data_store.use_namespace(code_namespace)
                _coverage = _discovery_coverage(
                    passes, sorted(_cov_ns.list_keys() or []),
                    lambda ks: _cov_ns.get_many(ks), _cov_mode)
                print(f"  Audited by some domain: {_coverage['after']} of "
                      f"{_coverage['auditable']} source files", flush=True)
            except Exception as _e:
                print(f"  Discovery coverage skipped ({type(_e).__name__}: {_e})", flush=True)
                _coverage = None

        def _filter_input_lines():
            """The relevance filter's input, the same for the full step and for
            the per-domain calls made while the audit runs."""
            filter_input_lines = [
                f"owner_repo: {source_repo}",
                f"reports_namespace: {reports_namespace}",
                f"source_namespace: {code_namespace}",
                f"output_directory: {output_directory}",
                f"source_id: {source_id}",
            ]
            # The relevance filter optionally pushes its four _*.md
            # analysis artifacts to a repo. With the carve-out removed
            # there's one destination: output_repo. Prefer output_token
            # for the push; fall back to source_token for the source-repo
            # fetch leg. The filter agent's input key is still named
            # `private_repo` internally — we feed output_repo into it.
            filter_pat = output_token or source_token
            if filter_pat:
                filter_input_lines.append(f"pat: {filter_pat}")
            if output_repo:
                filter_input_lines.append(f"private_repo: {output_repo}")
            # Only audit_guidance: namespaces are guidance. Other
            # supplementalData (deploy_config:, files: of a dependency) is
            # code the audit read; the filter took it as curated guidance.
            _guidance_only = ",".join(
                n.strip() for n in (supplemental_data or "").split(",")
                if n.strip().startswith("audit_guidance:"))
            if _guidance_only:
                filter_input_lines.append(
                    f"audit_guidance_namespaces: {_guidance_only}"
                )
            if security_model_url:
                filter_input_lines.append(
                    f"security_model_url: {security_model_url}"
                )
            # Pre-built profile namespace from Step 1.5. When present, the filter
            # reads the already-synthesized profile instead of rebuilding it.
            if security_profile_ns_name:
                filter_input_lines.append(
                    f"security_profile_namespaces: {security_profile_ns_name}"
                )
            return filter_input_lines

        # =============================================================
        # Step 2.5: Applicability gate (opt-in: ASVS_APPLICABILITY_GATE)
        # =============================================================
        # Every L3 section gets a full bundle pass, including WebRTC, SAML,
        # LaTeX and mobile requirements on code that has none of them, and
        # each bundle re-reads its domain's files. One MEDIUM call per
        # chapter, from the file list, discovery's domains and the security
        # profile, names the sections whose SUBJECT is absent from the code;
        # those are reported N/A with the reason and not analysed. Opt-in,
        # because a wrong N/A is a missed finding: the call is told to leave
        # anything uncertain to the audit, and that an absent CONTROL is a
        # finding, not N/A. Each gated section is listed in the log.
        _gated = []   # (pass name, section id, reason)
        if _env_on("ASVS_APPLICABILITY_GATE") and passes:
            print(f"\n{'='*60}\nStep 2.5: Applicability gate\n{'='*60}", flush=True)
            await _mark("2.5 applicability gate")
            try:
                _asvs_all = data_store.use_namespace("asvs").get_all() or {}
                _req_text = {k[len("asvs:requirements:"):]: (v or {}).get("req_description", "")
                             for k, v in _asvs_all.items() if k.startswith("asvs:requirements:")}
                _prof = ""
                if security_profile_ns_name:
                    try:
                        _prof = data_store.use_namespace(security_profile_ns_name).get("profile.md") or ""
                    except Exception:
                        _prof = ""
                _paths = sorted(data_store.use_namespace(code_namespace).list_keys() or [])
                _dirs = {}
                for _pth in _paths:
                    _d = "/".join(_pth.split("/")[:-1][:4]) or "."
                    _dirs[_d] = _dirs.get(_d, 0) + 1
                _shared = (
                    "You decide which ASVS requirements cannot apply to a codebase because "
                    "the SUBJECT of the requirement does not exist in it at all -- for "
                    "example WebRTC requirements for code with no WebRTC, OAuth "
                    "authorization-server requirements for code that is not one, or "
                    "mobile requirements for a server library.\n\n"
                    "Rules:\n"
                    "- Mark a requirement not applicable ONLY when the file list, the "
                    "domains and the profile show no trace of the technology, protocol, "
                    "component role or feature it governs.\n"
                    "- A missing or weak CONTROL is never a reason: if the feature exists "
                    "and the control does not, that is a finding for the audit.\n"
                    "- When unsure, leave the requirement out. The audit will decide.\n\n"
                    "## Project security profile\n" + (_prof[:20000] or "(none)") +
                    "\n\n## Domains found by discovery\n" +
                    "\n".join(f"- {_p.get('name')}: {(_p.get('description') or '')[:300]} "
                               f"({len(_p.get('files') or [])} file patterns)" for _p in passes) +
                    "\n\n## Directories (files per directory)\n" +
                    "\n".join(f"- {_d} ({_n})" for _d, _n in sorted(_dirs.items())[:800]) +
                    "\n\n## Files\n" + "\n".join(_paths[:1500]) +
                    (f"\n(and {len(_paths) - 1500} more)" if len(_paths) > 1500 else ""))
                _by_ch = {}
                for _p in passes:
                    for _sid in _p.get("asvs_sections", []):
                        _by_ch.setdefault(_sid.split(".")[0], set()).add(_sid)
                _gate_cfg = tier("MEDIUM", reasoning_effort="none", max_tokens=4096)
                _gate_sem = asyncio.Semaphore(max(1, int(_gate_cfg.get("concurrency") or 1)))

                async def _gate_chapter(ch, sids):
                    _reqs = "\n".join(f"- {_s}: {(_req_text.get(_s) or '')[:400]}"
                                      for _s in sorted(sids, key=lambda x: [int(t) for t in x.split(".")]))
                    _msg = (f"## Requirements of ASVS chapter V{ch}\n{_reqs}\n\n"
                            "Return ONLY JSON: {\"not_applicable\": [{\"id\": \"X.Y.Z\", "
                            "\"reason\": \"<what the code would need to have, and that it has none>\"}]} "
                            "-- an empty list when every requirement could apply.")
                    try:
                        async with _gate_sem:
                            _raw, _ = await call_llm(
                                provider=_gate_cfg["provider"], model=_gate_cfg["model"],
                                messages=[{"role": "user", "content": _msg}],
                                parameters=_gate_cfg["params"], timeout=_gate_cfg["timeout"],
                                cache_prefix=_shared, **_stream_kw(_gate_cfg))
                        _m = re.search(r"\{[\s\S]*\}", _raw or "")
                        _got = json.loads(_m.group()).get("not_applicable") if _m else None
                        if not isinstance(_got, list):
                            raise ValueError("no not_applicable list in the answer")
                        return ch, [(str(g.get("id") or "").strip(), " ".join(str(g.get("reason") or "").split())[:400])
                                    for g in _got if isinstance(g, dict)]
                    except Exception as _ge:
                        print(f"  V{ch}: gate call failed ({type(_ge).__name__}: {_ge}); "
                              f"every section of the chapter is audited", flush=True)
                        return ch, []

                _answers = await asyncio.gather(*[_gate_chapter(c, ss) for c, ss in sorted(_by_ch.items())])
                _na = {}
                for _ch, _items in _answers:
                    for _sid, _why in _items:
                        if _sid in _by_ch.get(_ch, set()) and _why:
                            _na[_sid] = _why
                _reports_ns = data_store.use_namespace(reports_namespace)
                for _p in passes:
                    _keep = []
                    for _sid in _p.get("asvs_sections", []):
                        if _sid not in _na:
                            _keep.append(_sid)
                            continue
                        _stub = (f"# Security Audit Report: ASVS {_sid}\n\n"
                                 f"## ASVS-{_sid}\n\n**Status:** N/A\n\n"
                                 f"**Reason:** Not applicable: {_na[_sid]}\n\n"
                                 f"*Decided before analysis by the applicability gate "
                                 f"({_gate_cfg['model']}) from the file list, the domains found "
                                 f"by discovery and the security profile. The code was not "
                                 f"audited against this requirement.*\n")
                        try:
                            _reports_ns.set(f"{_p.get('name', 'unknown')}/{_sid}.md", _stub)
                            _gated.append((_p.get("name", "unknown"), _sid, _na[_sid]))
                            successes.append(_sid)
                        except Exception as _we:
                            print(f"  {_sid}: could not store the N/A report ({_we}); auditing it",
                                  flush=True)
                            _keep.append(_sid)
                    _p["asvs_sections"] = _keep
                passes = [_p for _p in passes if _p.get("asvs_sections")]
                total_sections = sum(len(_p.get("asvs_sections", [])) for _p in passes)
                print(f"  {len(_gated)} section(s) not applicable, {total_sections} to audit", flush=True)
                for _pn, _sid, _why in sorted(_gated, key=lambda g: [int(t) for t in g[1].split(".")]):
                    print(f"    N/A {_sid} [{_pn}]: {_why}", flush=True)
            except Exception as _gx:
                print(f"  Applicability gate failed ({type(_gx).__name__}: {_gx}); "
                      f"auditing every section", flush=True)

        # =============================================================
        # Step 3: Audit + push (with parallel section dispatch + bundling)
        # =============================================================
        await _mark("3 audit")
        print(f"\n{'='*60}\nStep 3: Auditing {total_sections} sections", flush=True)
        print(f"  Strategy: pass-parallel ({PASS_CONCURRENCY}-way) + section bundling", flush=True)
        print(f"  Pushing to: {push_repo}\n{'='*60}", flush=True)

        section_semaphore = asyncio.Semaphore(PASS_CONCURRENCY)

        # Global GitHub push throttle, shared across ALL bundles.
        #
        # IMPORTANT: GitHub's contents API serializes commits to a branch —
        # each commit must reference the current branch HEAD as its parent.
        # When N commits race against the same branch, only one wins; the
        # rest get 409 Conflict. The push agent retries on 409, but with
        # high concurrency the same races repeat across retries.
        #
        # Default 1 (fully serialized) eliminates the races entirely. The
        # cost is wall-clock: each push is ~1-2s, so 70 pushes adds ~2 min
        # to a run. Acceptable for the determinism it gives us.
        #
        # Higher values are technically possible — the push agent's
        # retry-on-409 absorbs some collisions — but in practice anything
        # above 2-3 starts losing pushes after retries. If you need
        # maximum throughput, switch to a Git Trees API approach instead
        # (one atomic commit for many files); that's a bigger rewrite.
        GITHUB_PUSH_CONCURRENCY = int(_extras["ASVS_GITHUB_PUSH_CONCURRENCY"])
        github_push_sem = asyncio.Semaphore(GITHUB_PUSH_CONCURRENCY)
        print(f"  GitHub push concurrency: {GITHUB_PUSH_CONCURRENCY}", flush=True)

        # DO NOT START A BUNDLE INTO AN OUTAGE. On a 17k-file gateway
        # (2026-12-15/16) llmao stopped answering six hours into the run and
        # the orchestrator kept starting bundles: in the next one, 327 of 403
        # inventory calls timed out, each after two tries of 600s, and its
        # sections were audited without a code map. Before a bundle starts,
        # each audit model is asked for one word. While one does not answer
        # (a timeout, a 5xx, or a rate limit that outlasts call_llm's own
        # retries) nothing new starts; bundles already running are left
        # alone. ASVS_OUTAGE_MAX_WAIT (seconds, default 1800) is how long to
        # wait before starting anyway; 0 turns the check off.
        try:
            _outage_max = float(os.environ.get("ASVS_OUTAGE_MAX_WAIT") or 1800)
        except ValueError:
            _outage_max = 1800.0
        _health = {"ok_at": 0.0, "lock": asyncio.Lock()}

        async def _wait_for_models(label):
            if _outage_max <= 0:
                return
            async with _health["lock"]:
                if _time.time() - _health["ok_at"] < 120:
                    return                      # another bundle just checked
                _waited, _step = 0.0, 60.0
                while True:
                    _down, _asked = [], set()
                    for _tn in ("HEAVY", "MEDIUM"):
                        _cfg = tier(_tn)
                        _id = (_cfg["provider"], _cfg["model"])
                        if _id in _asked:
                            continue
                        _asked.add(_id)
                        try:
                            await call_llm(
                                provider=_cfg["provider"], model=_cfg["model"],
                                messages=[{"role": "user", "content": "Reply with the one word: ok"}],
                                parameters={"max_tokens": 16}, timeout=90)
                        except Exception as _he:
                            _down.append(f"{_cfg['model']} ({type(_he).__name__})")
                    if not _down:
                        _health["ok_at"] = _time.time()
                        if _waited:
                            print(f"  [{label}] models answering again after "
                                  f"{_waited:.0f}s; starting", flush=True)
                        return
                    if _waited >= _outage_max:
                        print(f"  [{label}] {', '.join(_down)} still not answering after "
                              f"{_waited:.0f}s (ASVS_OUTAGE_MAX_WAIT); starting anyway",
                              flush=True)
                        return
                    print(f"  [{label}] not starting yet: {', '.join(_down)} not answering; "
                          f"checking again in {_step:.0f}s", flush=True)
                    await asyncio.sleep(_step)
                    _waited += _step
                    _step = min(300.0, _step * 2)

        # WHAT WAS READ. Being on a domain's list is not being read: a bundle
        # selects files from its list, and parts of large files. Each bundle
        # reports what its model calls were shown; the report then says what
        # nobody read, instead of leaving a reader to take "no finding" for
        # "checked". 3 = in full, 2 = in part, 1 = declarations only.
        _reading = {"files": {}, "bundles": 0, "no_detail": 0}

        def _note_reading(audit_output_text):
            _md = None
            try:
                if (audit_output_text or "").lstrip().startswith("{"):
                    _md = (json.loads(audit_output_text) or {}).get("metadata")
            except Exception:
                _md = None
            _reading["bundles"] += 1
            if not isinstance(_md, dict) or "read_whole" not in _md:
                _reading["no_detail"] += 1
                return
            for _k, _v in (("read_whole", 3), ("read_in_part", 2), ("read_declarations", 1)):
                for _p in _md.get(_k) or []:
                    _reading["files"][_p] = max(_reading["files"].get(_p, 0), _v)

        def _reading_summary():
            """Counts over the source files, or None when they are not known."""
            if not _coverage or not _reading["bundles"] or not _coverage.get("files"):
                return None
            _all = _coverage["files"]
            _lv = {f: _reading["files"].get(f, 0) for f in _all}
            return {"auditable": len(_all), "listed": _coverage["after"],
                    "whole": sum(v == 3 for v in _lv.values()),
                    "part": sum(v == 2 for v in _lv.values()),
                    "declarations": sum(v == 1 for v in _lv.values()),
                    "unread": sum(v == 0 for v in _lv.values()),
                    "no_detail": _reading["no_detail"], "withdrawn": len(_withdrawn_lines)}

        # Findings the bundles withdrew after checking them against the
        # source, read from the reports so results replayed from the cache
        # are included.
        _withdrawn_lines = []

        def _note_withdrawn(pass_name, sid, report):
            for _l in re.findall(r"(?m)^- \*\*Withdrawn after source check\*\*: (.+)$", report or ""):
                if not any(x[1] == sid and x[2] == _l for x in _withdrawn_lines):
                    _withdrawn_lines.append((pass_name, sid, _l))

        def _coverage_md():
            _s = _reading_summary()
            _lv = _reading["files"]
            out = ["# What this audit read", ""]
            out += [f"| | Source files |", "|---|---|",
                    f"| In the repository (tests, docs, translations, styles and images left out) | {_s['auditable']:,} |",
                    f"| On some domain's list | {_s['listed']:,} |",
                    f"| Read in full by at least one pass | {_s['whole']:,} |",
                    f"| Read in part | {_s['part']:,} |",
                    f"| Declarations only | {_s['declarations']:,} |",
                    f"| **Not read** | **{_s['unread']:,}** |", ""]
            out += ["A file counts as read when a deep-analysis call was given its source, for some of "
                    "the requirements, not necessarily all of them. No finding in a file that was "
                    "not read means nothing about that file.", ""]
            if _s["no_detail"]:
                out += [f"{_s['no_detail']} of {_reading['bundles']} audit call(s) did not say what they "
                        "read (single-section audits, failures and requirements with no relevant code), "
                        "so some files counted as not read may have been.", ""]
            for _t, _want in (("Not read", 0), ("Declarations only", 1), ("Read in part", 2)):
                _fs = [f for f in _coverage["files"] if _lv.get(f, 0) == _want]
                if not _fs:
                    continue
                _by = {}
                for f in _fs:
                    _by.setdefault(f.rsplit("/", 1)[0] if "/" in f else ".", []).append(f.rsplit("/", 1)[-1])
                out += [f"## {_t} ({len(_fs):,})", ""]
                for d in sorted(_by, key=lambda d: (-len(_by[d]), d)):
                    out.append(f"- `{d}/` ({len(_by[d])}): " + ", ".join(sorted(_by[d])))
                out.append("")
            return "\n".join(out)

        def _withdrawn_md():
            out = ["# Findings withdrawn after a source check", "",
                   "The audit model reported these. Each was then checked against "
                   "the code around it, and withdrawn because a control was found, quoted from the "
                   "source, and agreed on by a second look. They are not in the consolidated report. "
                   "If one of them looks wrongly withdrawn, that is worth knowing: "
                   "`ASVS_VERIFY_ABSENCE=off` keeps them all.", "",
                   "| Requirement | Domain | Finding, reason and control |", "|---|---|---|"]
            for pn, sid, l in sorted(_withdrawn_lines, key=lambda x: [int(n) for n in re.findall(r"\d+", x[1])]):
                out.append(f"| {sid} | {pn} | " + l.replace("|", "\\|") + " |")
            return "\n".join(out) + "\n"

        async def run_bundle(pass_def, section_chunk):
            """Run a chunk of sections from one pass.

            - For chunks of 1 section: call `asvs_audit` (single-section).
            - For chunks of >1 section: call `asvs_bundle` (NEW agent),
              which audits all sections in one Opus deep-analysis pass.
            """
            async with section_semaphore:
                await _wait_for_models(pass_def.get("name", "unknown"))
                pass_name = pass_def.get("name", "unknown")
                include_files = pass_def.get("files", [])
                domain_context = pass_def.get("domain_context", "")
                pass_output_dir = f"{push_directory}/{pass_name}" if push_directory else pass_name

                bundle_label = f"{section_chunk[0]}..{section_chunk[-1]}" if len(section_chunk) > 1 else section_chunk[0]
                print(f"  [{pass_name}] {'bundle' if len(section_chunk) > 1 else 'single'}: {bundle_label} ({len(section_chunk)} sections)", flush=True)

                local_successes = []
                local_failures = []
                local_outputs = []

                # ----- Audit call: route to bundle agent or single-section agent -----
                try:
                    if len(section_chunk) == 1:
                        audit_result = await gofannon_client.call(
                            agent_name="asvs_audit",
                            input_dict={
                                "inputText": json.dumps({
                                    "namespaces": namespaces,
                                    "asvs": section_chunk[0],
                                    "includeFiles": include_files,
                                    "domainContext": domain_context,
                                    "severityThreshold": severity_threshold,
                                    "falsePositiveGuidance": false_positive_guidance,
                                    "security_profile_namespaces": security_profile_ns_name,
                                })
                            }
                        )
                    else:
                        audit_result = await gofannon_client.call(
                            agent_name="asvs_bundle",  # NEW agent
                            input_dict={
                                "inputText": json.dumps({
                                    "namespaces": namespaces,
                                    "asvs_sections": section_chunk,
                                    "includeFiles": include_files,
                                    "domainContext": domain_context,
                                    "severityThreshold": severity_threshold,
                                    "falsePositiveGuidance": false_positive_guidance,
                                    "security_profile_namespaces": security_profile_ns_name,
                                })
                            }
                        )
                    audit_output_text = audit_result.get("outputText", "")
                except Exception as e:
                    print(f"  [{pass_name}] Bundle {bundle_label} AUDIT FAILED: {e}", flush=True)
                    for s in section_chunk:
                        local_failures.append(f"{s} (audit): {e}")
                    return local_successes, local_failures, local_outputs, pass_output_dir

                # ----- Parse output: bundled JSON envelope or single-section markdown -----
                # GUARDRAIL: _parse_audit_output now returns dict of
                # {sid: (report_text, status_signal)}. Signals: "ok" /
                # "no_relevant_code" (both success), "bundle_error" /
                # "missing_section" / "malformed_multi" (all failure shapes).
                per_section_parsed = _parse_audit_output(audit_output_text, section_chunk)
                _note_reading(audit_output_text)
                for _sid, _pr in per_section_parsed.items():
                    _note_withdrawn(pass_name, _sid, _pr[0])

                # ----- Push per-section reports in parallel (throttled) -----
                # Uses the SHARED github_push_sem from outer scope so all
                # bundles across all passes contend for the same global
                # concurrency budget — not per-bundle as before.

                # Per-section reports go to CouchDB only — never to GitHub.
                # Storing them as commits in the private repo would surface
                # finding titles on the public commits@tooling.apache.org
                # mailing list. Consolidate reads from this same namespace
                # in Phase 1 instead of fetching from GitHub.
                #
                # Key format: "{pass_name}/{section_id}.md" — preserves the
                # pass-grouping that the GitHub layout used so consolidate
                # can list by pass and the same logical structure is
                # available for any future tooling.
                reports_ns = data_store.use_namespace(reports_namespace)

                async def store_one(section_id, report_text):
                    try:
                        key = f"{pass_name}/{section_id}.md"
                        reports_ns.set(key, report_text)
                        return section_id, None
                    except Exception as e:
                        err_str = str(e) or f"{type(e).__name__} (no detail)"
                        return section_id, err_str

                push_results = await asyncio.gather(*[
                    store_one(sid, parsed[0]) for sid, parsed in per_section_parsed.items()
                ])
                # GUARDRAIL: a successful CouchDB write of an ERROR-status
                # stub is NOT an audit success. Sections whose parser signal
                # is anything other than "ok" or "no_relevant_code" go into
                # local_failures even though the store itself succeeded, so
                # the run summary reflects the real audit-phase outcome.
                section_signals = {sid: parsed[1] for sid, parsed in per_section_parsed.items()}
                _failure_signals = {"bundle_error", "missing_section", "malformed_multi",
                                    "parse_failed"}
                for sid, err in push_results:
                    if err is not None:
                        local_failures.append(f"{sid} (store): {err}")
                        print(f"    [{pass_name}] {sid}: store failed: {err}", flush=True)
                        continue
                    signal = section_signals.get(sid, "ok")
                    if signal in _failure_signals:
                        local_failures.append(f"{sid} (bundle): {signal}")
                        _what = ("with its raw analysis, no verdict"
                                 if signal == "parse_failed" else "as ERROR stub")
                        print(
                            f"    [{pass_name}] {sid}: stored {_what} "
                            f"(signal={signal}) — counted as failure",
                            flush=True,
                        )
                    else:
                        local_successes.append(sid)
                        # Annotate the success log line when the success is
                        # a deliberate N/A so an operator skimming the log
                        # can see at a glance which sections were genuinely
                        # not applicable vs. which were affirmatively audited.
                        suffix = " [N/A: no relevant code]" if signal == "no_relevant_code" else ""
                        print(f"    [{pass_name}] {sid}: stored{suffix}", flush=True)
                local_outputs.extend(parsed[0] for parsed in per_section_parsed.values())

                return local_successes, local_failures, local_outputs, pass_output_dir

        # ----- Build the work list: chunk each pass's sections into bundles -----
        work_items = []
        for pass_def in passes:
            sections = pass_def.get("asvs_sections", [])
            if BUNDLE_MAX_SECTIONS <= 1 or len(sections) < BUNDLE_MIN_SECTIONS:
                # No bundling: each section is its own item
                for s in sections:
                    work_items.append((pass_def, [s]))
            else:
                # Chunk into bundles of up to BUNDLE_MAX_SECTIONS. A remainder
                # smaller than BUNDLE_MIN_SECTIONS is folded into the previous
                # bundle instead of running alone: every work item re-reads the
                # domain's whole file set, so a lone leftover section costs as
                # much as a full bundle. On run 2026-09-22 crypto's 7 sections
                # split 6 + 1, and 4.4.1 alone re-read 38 files in 8 HEAVY
                # batches; folded, it is one bundle of 7.
                chunks = [sections[i:i + BUNDLE_MAX_SECTIONS]
                          for i in range(0, len(sections), BUNDLE_MAX_SECTIONS)]
                if len(chunks) > 1 and len(chunks[-1]) < BUNDLE_MIN_SECTIONS:
                    tail = chunks.pop()
                    chunks[-1] = chunks[-1] + tail
                    print(f"  [{pass_def.get('name', 'unknown')}] folded {len(tail)} leftover "
                          f"section(s) into the previous bundle ({len(chunks[-1])} sections)",
                          flush=True)
                for chunk in chunks:
                    work_items.append((pass_def, chunk))

        print(f"  Total work items (post-bundling): {len(work_items)}", flush=True)
        print(f"  Avg sections/item: {total_sections / max(1, len(work_items)):.1f}", flush=True)

        # Track output dirs (for consolidation)
        seen_pass_dirs = set()
        for pass_def, _ in work_items:
            pn = pass_def.get("name", "unknown")
            d = f"{push_directory}/{pn}" if push_directory else pn
            if d not in seen_pass_dirs:
                report_directories.append(d)
                seen_pass_dirs.add(d)
        # Passes whose sections the applicability gate answered have reports
        # (the N/A ones) even when nothing in them is audited.
        for pn, _sid, _why in _gated:
            d = f"{push_directory}/{pn}" if push_directory else pn
            if d not in seen_pass_dirs:
                report_directories.append(d)
                seen_pass_dirs.add(d)

        # LARGEST WORK FIRST. Work items wait on section_semaphore in list
        # order, and discover lists domains smallest-first, so the longest
        # bundles used to start last: on run 2026-09-22 the run ended with
        # two large bundles (6 requests) on a box that had been serving 12.
        # Starting the biggest first lets them overlap everything else and
        # leaves short items for the tail (longest-processing-time-first
        # scheduling). Cost is estimated by the domain's lines, since every
        # work item re-reads its domain's whole file set. Report directories
        # above keep discover's order; only dispatch order changes.
        work_items.sort(key=lambda it: -(it[0].get("estimated_lines") or 0))
        # ONE BUNDLE OF EACH DOMAIN BEFORE THE REST. Largest-first alone puts
        # the biggest domain's bundles side by side: on a 17k-file gateway
        # (2026-12-15) the first three bundles were all the identity domain,
        # each built the same 418-call inventory at the same moment (1,254
        # calls for 418 answers), and the burst is what tripped the model's
        # rate limit. With one bundle per domain leading, whatever a domain's
        # bundles share (its inventory, its prompt prefix) is built once and
        # found in the cache by the bundles behind it. The order within each
        # group is still largest first. ASVS_DISPATCH_DOMAIN_FIRST=false
        # restores plain largest-first.
        if (os.environ.get("ASVS_DISPATCH_DOMAIN_FIRST") or "true").strip().lower() not in (
                "0", "false", "no", "off"):
            _seen_dom, _lead, _rest = set(), [], []
            for _it in work_items:
                _dn = _it[0].get("name", "unknown")
                (_rest if _dn in _seen_dom else _lead).append(_it)
                _seen_dom.add(_dn)
            work_items = _lead + _rest
        print("  Dispatch order (one bundle per domain, then largest first): "
              + ", ".join(f"{p.get('name', '?')}[{len(c)}]" for p, c in work_items[:8])
              + (" ..." if len(work_items) > 8 else ""), flush=True)

        # ----- Dispatch all work items in parallel (T1) -----
        # TRIAGE EACH DOMAIN AS SOON AS IT IS AUDITED. The relevance filter
        # used to start only when the last bundle of the run had finished,
        # although a domain's reports are final as soon as its own bundles
        # are. When the last work item of a pass finishes, the filter triages
        # that pass's reports (only_passes) beside the rest of the audit, one
        # pass at a time, and Step 3.7 then reuses those results and only
        # writes the filtered reports. ASVS_FILTER_EARLY=false waits as before.
        _filter_early = (os.environ.get("ASVS_FILTER_EARLY") or "true").strip().lower() not in (
            "0", "false", "no", "off")
        _left_in_pass = {}
        for _pd, _ in work_items:
            _left_in_pass[_pd.get("name", "unknown")] = _left_in_pass.get(_pd.get("name", "unknown"), 0) + 1
        _early_sem = asyncio.Semaphore(1)
        _early_tasks = []

        async def _filter_pass_early(pass_name):
            async with _early_sem:
                try:
                    _r = await gofannon_client.call(
                        agent_name="asvs_relevance_filter",
                        input_dict={"inputText": "\n".join(
                            _filter_input_lines() + [f"only_passes: {pass_name}"])})
                    print(f"  [{pass_name}] early triage: "
                          f"{(_r or {}).get('outputText', '')[:300]}", flush=True)
                except Exception as _fe:
                    print(f"  [{pass_name}] early triage failed ({type(_fe).__name__}: {_fe}); "
                          f"Step 3.7 triages it", flush=True)

        async def _run_and_count(pass_def, chunk):
            try:
                return await run_bundle(pass_def, chunk)
            finally:
                _pn = pass_def.get("name", "unknown")
                _left_in_pass[_pn] -= 1
                if _filter_early and _left_in_pass[_pn] == 0:
                    _early_tasks.append(asyncio.create_task(_filter_pass_early(_pn)))

        bundle_results = await asyncio.gather(
            *[_run_and_count(p, s) for p, s in work_items],
            return_exceptions=True,
        )
        # The passes that finished last are still being triaged; Step 3.7
        # needs their results, so wait for them here.
        if _early_tasks:
            await asyncio.gather(*_early_tasks, return_exceptions=True)

        for r in bundle_results:
            if isinstance(r, Exception):
                failures.append(f"bundle dispatch: {r}")
                continue
            local_successes, local_failures, local_outputs, _ = r
            successes.extend(local_successes)
            failures.extend(local_failures)
            all_outputs.extend(local_outputs)

        print(f"\n  Audit phase complete: {len(successes)} succeeded, {len(failures)} failed", flush=True)
        # ---- Run health: is this run fit to teach memory? ----
        # A broken run still publishes its report, but its findings are not
        # written to memory (compare and patches get "memory": false): they
        # would become priors and triage items for every later scan, and
        # memory has no provisional state to take them back.
        # ASVS_BROKEN_FAILURE_SHARE (default 0.25): share of sections that
        # failed above which the run counts as broken; 1 turns it off.
        try:
            _broken_share = float(os.environ.get("ASVS_BROKEN_FAILURE_SHARE") or 0.25)
        except ValueError:
            _broken_share = 0.25
        total_sections = int(locals().get("total_sections") or 0)   # unset on paths that audit nothing
        _attempted = max(1, total_sections)
        _failed_share = len(failures) / _attempted
        _run_health = {"sections": total_sections, "succeeded": len(successes),
                       "failed": len(failures), "failed_share": round(_failed_share, 3),
                       "broken": False, "reasons": []}
        if total_sections and _failed_share > _broken_share:
            _run_health["broken"] = True
            _run_health["reasons"].append(f"{len(failures)} of {total_sections} sections failed")
        if total_sections and not successes:
            _run_health["broken"] = True
            _run_health["reasons"].append("no section succeeded")
        _run_health["memory_written"] = bool(_MEMORY_FLAG) and not _run_health["broken"]
        if _run_health["broken"] and _MEMORY_FLAG:
            print(f"  Run is broken ({'; '.join(_run_health['reasons'])}): the report is still "
                  f"published, but nothing from it is written to memory", flush=True)
        # Name them, so the log says which sections to rerun without a grep
        # through thousands of lines. Each is "<section> (<where>): <why>".
        for _f in failures:
            print(f"    FAILED {_f}", flush=True)

        # =============================================================
        # Optional: clean up stale reports from previous runs
        #
        # When discovery (temperature 0.7) reassigns ASVS sections to
        # different domains across runs, old per-section reports remain
        # in their previous domain folders even though the current run
        # produced fresh reports under different folders. These orphans
        # accumulate in the repo and confuse downstream tooling
        # (consolidate-only reruns, QA scripts, finding-count tools).
        #
        # Strict guarantees on what gets deleted:
        #   - Only files matching `^\d+\.\d+\.\d+\.md$` (per-section reports)
        #   - Only inside subdirectories of the commit-hash dir that are
        #     NOT in this run's `report_directories`
        #   - Never touches `consolidated*.md`, `issues*.md`, or any
        #     `rerun/` subdirectory
        #   - Never runs when there were audit failures (something may
        #     have gone wrong; don't compound the problem by deleting)
        # =============================================================
        if clean_stale_reports and successes and not failures:
            print(f"\n{'='*60}\nStep 3.5: Cleaning stale per-section reports\n{'='*60}", flush=True)
            await _mark("3.5 stale-report cleanup")
            try:
                # Per-section reports now live in CouchDB under
                # reports_namespace, keyed as "{pass_name}/{section_id}.md".
                # On re-runs at the same commit but with different pass
                # groupings (e.g. different domain discovery output), keys
                # from prior runs accumulate. Remove any keys whose
                # pass-prefix isn't in current_pass_basenames.
                current_pass_basenames = set()
                for d in report_directories:
                    bn = d.rstrip("/").split("/")[-1]
                    current_pass_basenames.add(bn)

                reports_ns = data_store.use_namespace(reports_namespace)
                all_keys = reports_ns.list_keys() or []
                orphan_keys = []
                for k in all_keys:
                    # key is "{pass_name}/{section_id}.md"
                    pass_part = k.split("/", 1)[0] if "/" in k else ""
                    if pass_part and pass_part not in current_pass_basenames:
                        orphan_keys.append(k)

                if not orphan_keys:
                    print(f"  No orphan keys to clean", flush=True)
                else:
                    print(f"  Found {len(orphan_keys)} orphan keys "
                          f"(passes not in current run: "
                          f"{sorted(set(k.split('/', 1)[0] for k in orphan_keys))})", flush=True)
                    # delete_many bulks the orphan wipe into one round
                    # trip. Per-key delete() loop here could be hundreds
                    # of HTTP calls for a multi-pass run with cumulative
                    # stale keys.
                    try:
                        deleted = reports_ns.delete_many(orphan_keys)
                    except Exception as de:
                        print(f"    delete_many failed for {len(orphan_keys)} orphan keys: {de}", flush=True)
                        deleted = 0
                    print(f"  Deleted {deleted} stale keys from {reports_namespace}", flush=True)
            except Exception as e:
                # Cleanup failures shouldn't block consolidation
                print(f"  Cleanup encountered an error (continuing): {type(e).__name__}: {e}", flush=True)
        elif clean_stale_reports and failures:
            print(f"\n  cleanStaleReports=true but {len(failures)} audit failures — "
                  f"skipping cleanup to avoid deleting reports during a partial run", flush=True)
        # If clean_stale_reports is False (default), nothing happens here.

        # =============================================================
        # Step 3.7: Relevance filter (NEW)
        # =============================================================
        # Triage findings against the project's own documented threat
        # model before consolidation. asvs_relevance_filter auto-
        # discovers SECURITY.md, AGENTS.md, docs/security/* from the
        # source repo (walking both the downloaded source namespace
        # AND the GitHub repo root, so monorepo-subdir audits inherit
        # the top-level project docs), synthesizes a Project Security
        # Profile, and drops or downgrades findings the project
        # documents as out-of-scope.
        #
        # Outputs are written to audit-reports-filtered:{output_dir}
        # in CouchDB; the four _*.md analysis artifacts also get
        # pushed to {output_repo}/{output_directory}/ when an output
        # repo + PAT are configured.
        #
        # Fail-soft end-to-end: if the filter fails or returns no
        # usable namespace, consolidate reads from the original
        # audit-reports namespace and the pipeline behaves as if the
        # filter weren't installed.
        filtered_reports_namespace = reports_namespace  # safe default
        if successes:
            print(f"\n{'='*60}\nStep 3.7: Relevance filter\n{'='*60}", flush=True)
            await _mark("3.7 relevance filter")
            filter_input_lines = _filter_input_lines()
            try:
                filter_result = await gofannon_client.call(
                    agent_name="asvs_relevance_filter",
                    input_dict={"inputText": "\n".join(filter_input_lines)},
                )
                filter_output = ""
                filter_ns = ""
                if isinstance(filter_result, dict):
                    filter_output = filter_result.get("outputText", "") or ""
                    filter_ns = filter_result.get("filteredReportsNamespace", "") or ""
                if filter_output:
                    print(filter_output, flush=True)
                if filter_ns and not filter_output.startswith("Error:"):
                    filtered_reports_namespace = filter_ns
                    print(f"  Consolidate will read from: {filtered_reports_namespace}", flush=True)
                else:
                    print(
                        f"  Filter did not return a usable namespace; "
                        f"falling back to {reports_namespace}",
                        flush=True,
                    )
            except Exception as e:
                print(
                    f"  Relevance filter raised; falling back to "
                    f"{reports_namespace}: {type(e).__name__}: {e}",
                    flush=True,
                )

        # =============================================================
        # Step 4: Consolidate
        # =============================================================
        # Reads from filtered_reports_namespace (set by Step 3.7 to
        # audit-reports-filtered:* when the filter succeeded, else
        # falls back to the raw audit-reports:* namespace).
        try:
            _xref_extra = await _xref_task
        except Exception as _xe:
            print(f"  WARNING: issue/PR snapshot task failed ({type(_xe).__name__}: {_xe})",
                  flush=True)
            _xref_extra = []
        if consolidate and successes:
            print(f"\n{'='*60}\nStep 4: Consolidating reports\n  Pushing to: {push_repo}\n{'='*60}", flush=True)
            await _mark("4 consolidate")
            # Build a flat list of every section ID audited in this run, so
            # consolidate can filter out stale reports from prior runs that
            # share the output directories.
            audited_sections = set()
            for sections_in_domain in domain_groups.values():
                for s in sections_in_domain:
                    audited_sections.add(s)
            sections_arg = ", ".join(sorted(audited_sections))

            # `directories` was historically a list of GitHub paths like
            # "ASVS/reports/steve/v3/d0aa7e9/all". Now per-section reports
            # live in CouchDB under the reports_namespace; the dir suffix
            # (the pass name, e.g. "all" or "l1") becomes a key prefix
            # within that namespace. Pass both to consolidate so it knows
            # where to read.
            pass_prefixes = []
            for d in report_directories:
                # Extract the trailing pass name from each historical dir path
                pass_prefixes.append(d.rsplit("/", 1)[-1])

            try:
                consolidate_input_lines = [
                    f"repo: {push_repo}",
                    f"pat: {push_token}",
                    f"directories: {', '.join(pass_prefixes)}",
                    f"output: {push_directory}",
                    f"sections: {sections_arg}",
                    f"source: {source_id}",
                    f"reports_namespace: {filtered_reports_namespace}",
                ]
                if branch:
                    consolidate_input_lines.append(f"branch: {branch}")
                # Sections whose audit failed have no report; name them so
                # the report says they were not audited instead of leaving
                # them out (a 17k-file gateway: chapter 8, silently).
                _failed_secs = {}
                for _fl in failures:
                    _fm = re.match(r"\s*(\d+\.\d+(?:\.\d+)?) \((\w+)\): (.*)", str(_fl))
                    if _fm and _fm.group(1) not in _failed_secs:
                        _failed_secs[_fm.group(1)] = (
                            f"{_fm.group(2)} failed: "
                            + " ".join(_fm.group(3).split())[:200].replace("||", "|"))
                if _failed_secs:
                    consolidate_input_lines.append(
                        "failed: " + " || ".join(f"{k}={v}" for k, v in _failed_secs.items()))
                _rs_sum = _reading_summary()
                if _rs_sum:
                    print(f"  Source files read: {_rs_sum['whole']:,} in full, {_rs_sum['part']:,} in "
                          f"part, {_rs_sum['declarations']:,} by declarations, {_rs_sum['unread']:,} "
                          f"not read, of {_rs_sum['auditable']:,}", flush=True)
                    consolidate_input_lines.append("coverage: " + json.dumps(_rs_sum))
                if _withdrawn_lines:
                    print(f"  Findings withdrawn after a source check: {len(_withdrawn_lines)}", flush=True)
                consolidate_result = await gofannon_client.call(
                    agent_name="asvs_consolidate",
                    input_dict={
                        "inputText": "\n".join(consolidate_input_lines),
                        "domainGroups": json.dumps(domain_groups),
                        "level": level or "L3",
                        "severityThreshold": severity_threshold,
                    }
                )
                # asvs_consolidate's top-level except wrapper returns
                # outputText starting with "Error:" when the body raised.
                # Treat that as a failure even though the call itself
                # didn't throw — otherwise we'd silently mark a broken
                # consolidation as success and proceed to the redaction
                # step, which would then 404 on the missing files.
                consolidate_output = ""
                if isinstance(consolidate_result, dict):
                    consolidate_output = consolidate_result.get("outputText", "") or ""
                if consolidate_output.startswith("Error:"):
                    err_excerpt = consolidate_output[:300]
                    failures.append(f"consolidation: {err_excerpt}")
                    print(f"  Consolidation FAILED: {err_excerpt}", flush=True)
                else:
                    print(f"  Consolidation done", flush=True)

                    # ---- Cross-reference findings vs open issues/PRs ------
                    # Reads the commit-pinned snapshot written before
                    # discovery and the structured findings persisted by
                    # consolidate; the compare agent RETURNS report_md and
                    # this orchestrator pushes it as issues_cross_reference.md.
                    # Always runs after a successful consolidation.
                    # Best-effort: never fail the run on it. Sets
                    # cross_reference_done so the metadata writer lists the
                    # file authoritatively.
                    cross_reference_done = False
                    _xref_md = ""
                    _xref_annotations = []
                    try:
                        cmp_resp = await gofannon_client.call(
                            agent_name="asvs_compare_open_issues_prs",
                            input_dict={"inputText": json.dumps({
                                "repo": repo_owner_name,
                                "sha": commit_hash,
                                "reports_namespace": filtered_reports_namespace,
                                "extra_repos": _xref_extra,
                                # For the match step: the audited path (the
                                # origin earlier findings were written under)
                                # and a token to check what changed since an
                                # earlier decision.
                                "audited": download_source,
                                "token": source_token,
                                # A broken run teaches memory nothing.
                                "memory": not _run_health.get("broken"),
                            })},
                        )
                        cmp_out = json.loads(cmp_resp.get("outputText", "{}"))
                        if "error" in cmp_out:
                            print(f"  Cross-reference skipped: {cmp_out['error']}", flush=True)
                        else:
                            s = cmp_out.get("summary", {})
                            print(f"  Cross-reference: {s.get('tracked',0)} tracked, "
                                  f"{s.get('addressed',0)} addressed by open PR, "
                                  f"{s.get('fixed',0)} closed as completed, "
                                  f"{s.get('rejected',0)} closed as not planned, "
                                  f"{s.get('unaddressed',0)} unaddressed "
                                  f"(of {s.get('findings',0)})", flush=True)
                            _xref_md = cmp_out.get("report_md") or ""
                            _xref_annotations = cmp_out.get("annotations") or []
                            _run_summary["cross_reference"] = s
                            # Compare writes the memory entries; an annotation
                            # with seen_again marked an earlier entry instead.
                            _run_summary["memory_seen_again"] = sum(
                                1 for _a in _xref_annotations if _a.get("seen_again"))
                            _run_summary["memory_written"] = sum(
                                1 for _a in _xref_annotations
                                if _a.get("memory_id") and not _a.get("seen_again"))
                    except Exception as e:
                        print(f"  WARNING: cross-reference call failed ({e})", flush=True)

                    # ---- Step 4.5: propose patches ------------------------
                    # One FINDING-NNN.patch per surviving finding, written as
                    # siblings of consolidated.md, with consolidated.md,
                    # issues.md, issues_cross_reference.md and
                    # _cvss_annotations.md re-linked to them -- all in ONE
                    # commit made by the patch agent. It reads the structured
                    # findings, the source at this commit, consolidate's
                    # mirrored outputs, and the cross-reference (findings
                    # closed as not planned, or with an open PR, are skipped).
                    #
                    # On by default; ASVS_PROPOSE_PATCHES=false turns it off.
                    # Best-effort: on any failure the cross-reference is pushed
                    # below exactly as before and the run continues.
                    patches_done = False
                    patches_summary = {}
                    _patch_flag = str(os.environ.get("ASVS_PROPOSE_PATCHES", "true")).strip().lower()
                    if _patch_flag not in ("0", "false", "no", "off"):
                        print(f"\n{'='*60}\nStep 4.5: Proposing patches\n{'='*60}", flush=True)
                        await _mark("4.5 propose patches")
                        _cons_ns = (f"consolidation:{push_repo.strip().strip('/')}/"
                                    + "+".join(sorted(p.strip().strip("/") for p in pass_prefixes
                                                      if p.strip())))
                        try:
                            p_resp = await gofannon_client.call(
                                agent_name="asvs_propose_patches",
                                input_dict={"inputText": json.dumps({
                                    "repo": push_repo,
                                    "token": push_token,
                                    "directory": push_directory,
                                    "source_namespace": code_namespace,
                                    "reports_namespace": filtered_reports_namespace,
                                    "memory": not _run_health.get("broken"),
                                    "consolidation_namespace": _cons_ns,
                                    "source_id": source_id,
                                    "path_prefix": source_path_prefix,
                                    "cross_reference_md": _xref_md,
                                    "compare_annotations": _xref_annotations,
                                    "extra_source_namespaces": [
                                        _n.strip() for _n in (supplemental_data or "").split(",")
                                        if _n.strip().startswith("files:")
                                        and _n.strip() != code_namespace],
                                }, default=str)},
                            )
                            p_out = json.loads(p_resp.get("outputText", "{}") or "{}")
                            if "error" in p_out:
                                print(f"  Patches skipped: {p_out['error']}", flush=True)
                            else:
                                patches_summary = p_out.get("summary") or {}
                                patches_done = bool(p_out.get("committed"))
                                if p_out.get("cross_reference_pushed"):
                                    cross_reference_done = True
                                print(f"  Patches: {patches_summary.get('patches', 0)} proposed "
                                      f"for {patches_summary.get('findings', 0)} finding(s); "
                                      f"{patches_summary.get('disputed', 0)} disputed"
                                      + ("" if patches_done else
                                         f"; NOT committed ({p_out.get('commit_error')})"),
                                      flush=True)
                        except Exception as e:
                            print(f"  WARNING: patch agent call failed "
                                  f"({type(e).__name__}: {e}); continuing", flush=True)

                    if _xref_md and not cross_reference_done:
                        try:
                            await gofannon_client.call(
                                agent_name="asvs_push_github",
                                input_dict={
                                    "inputText": json.dumps({
                                        "token": output_token,
                                        "repo": output_repo,
                                        "directory": push_directory,
                                        "fileName": "issues_cross_reference.md",
                                    }),
                                    "fileContents": _xref_md,
                                    "commitMessage": f"Add issue/PR cross-reference [{source_id}]",
                                },
                            )
                            cross_reference_done = True
                            print(f"  Cross-reference report pushed", flush=True)
                        except Exception as _pe:
                            print(f"  WARNING: could not push cross-reference report: {_pe}", flush=True)

                    # ---- Write metadata.yml into the leaf dir -------------
                    # Mirrors the scans-style manifest: project/repo/sha/date,
                    # models, asvs level, threat-model URL, findings_total, and
                    # the supporting files actually present. Best-effort: a
                    # failure here never fails the run.
                    try:
                        # findings_total: prefer the structured findings
                        # consolidate persists to consolidated_findings:{ns}
                        # (authoritative count); fall back to parsing the
                        # consolidate stdout, matching the phrasings it
                        # actually emits ("Total consolidated findings",
                        # "Total extracted findings", or "-> N findings").
                        ftotal = ""
                        try:
                            cf_ns = data_store.use_namespace(
                                f"consolidated_findings:{filtered_reports_namespace}")
                            cf_raw = cf_ns.get("findings")
                            if cf_raw:
                                _cf = json.loads(cf_raw) if isinstance(cf_raw, str) else cf_raw
                                if isinstance(_cf, list):
                                    ftotal = len(_cf)
                                    _run_summary["findings"] = len(_cf)
                                    for _x in _cf:
                                        _sv = str((_x or {}).get("severity") or "Unrated").strip().title()
                                        _run_summary["by_severity"][_sv] = (
                                            _run_summary["by_severity"].get(_sv, 0) + 1)
                        except Exception:
                            pass
                        if ftotal == "":
                            import re as _re
                            _m = (_re.search(r"Total consolidated findings[^:]*:\s*(\d+)", consolidate_output)
                                  or _re.search(r"Total extracted findings:\s*(\d+)", consolidate_output)
                                  or _re.search(r"(\d+)\s+findings\b", consolidate_output))
                            if _m:
                                ftotal = int(_m.group(1))

                        # Audit models actually used, derived from the resolved
                        # tiers. This previously read a name (ASVS_AUDIT_MODELS)
                        # that was never defined anywhere -- the NameError fired
                        # on every run and the except branch hardcoded
                        # ["one-model"], so the emitted metadata was a guess that
                        # happened to be right. Now it reports the real models.
                        models_list = sorted({tier(_t)["model"]
                                              for _t in ("HEAVY", "MEDIUM", "LIGHT")})

                        # threat-model URL: the explicitly-supplied canonical
                        # document if one was given, else the profile's
                        # highest-priority source document at the audited sha,
                        # else null. It used to fall back to SECURITY.md
                        # unconditionally: the 2026-11-07 webapp
                        # metadata linked a SECURITY.md that does not exist,
                        # beside security_profile_sources: [] saying no policy
                        # document was found.
                        _tm_sources = [x.strip() for x in
                                       security_profile_sources_line.strip("[] ").split(",")
                                       if x.strip()]
                        if security_model_url:
                            tm_url = security_model_url
                        elif _tm_sources and _tm_sources[0].startswith("http"):
                            tm_url = _tm_sources[0]
                        elif _tm_sources:
                            tm_url = (f"https://github.com/{repo_owner_name}/blob/"
                                      f"{commit_hash}/{_tm_sources[0].lstrip('/')}")
                        else:
                            tm_url = None

                        # supporting files: the analysis artifacts that this
                        # run actually produced. Probe the reports namespace /
                        # known outputs rather than hard-coding, since e.g.
                        # issues_cross_reference.md is absent when there are no
                        # issues/PRs to compare.
                        candidate_support = [
                            "_filter_drop_log.md", "_review_queue.md",
                            "_security_profile.md", "_suggested_audit_guidance.md",
                            "consolidated.md", "issues.md",
                            "issues_cross_reference.md",
                        ]
                        present_support = []
                        try:
                            chk_ns = data_store.use_namespace(filtered_reports_namespace)
                            present_keys = set(chk_ns.list_keys() or [])
                        except Exception:
                            present_keys = set()
                        for fn in candidate_support:
                            # consolidated.md/issues.md always produced on a
                            # successful consolidate; the _*.md come from the
                            # relevance filter; cross-ref only if it ran.
                            if fn in ("consolidated.md", "issues.md"):
                                present_support.append(fn)
                            elif fn in present_keys or any(k.endswith(fn) for k in present_keys):
                                present_support.append(fn)
                        if "cross_reference_done" in dir() and cross_reference_done:
                            if "issues_cross_reference.md" not in present_support:
                                present_support.append("issues_cross_reference.md")
                        if patches_done and "_proposed_patches.md" not in present_support:
                            present_support.append("_proposed_patches.md")
                        _extra_docs = []
                        if _reading_summary():
                            _extra_docs.append(("_coverage.md", _coverage_md()))
                        if _withdrawn_lines:
                            _extra_docs.append(("_withdrawn_findings.md", _withdrawn_md()))
                        for _dn, _db in _extra_docs:
                            try:
                                await gofannon_client.call(
                                    agent_name="asvs_push_github",
                                    input_dict={
                                        "inputText": "\n".join([
                                            f"repo: {push_repo}",
                                            f"token: {push_token}",
                                            f"directory: {push_directory}",
                                            f"filename: {_dn}",
                                            f"source: {source_id}",
                                        ]),
                                        "fileContents": _db,
                                    },
                                )
                                present_support.append(_dn)
                            except Exception as _de:
                                print(f"  WARNING: {_dn} write failed "
                                      f"({type(_de).__name__}: {_de})", flush=True)

                        # CLOSE THE LAST STEP BEFORE MEASURING IT.
                        #
                        # _step_rows() pairs consecutive marks, so N marks give
                        # N-1 rows and the newest mark is only ever a row's
                        # START. The final mark, "run complete", is added down
                        # in the Summary -- AFTER this block writes
                        # metadata.yml and _run_metrics.md. So at write time
                        # the most recently finished step had no end boundary
                        # and no row, and both artifacts were silently short by
                        # one step while the log printed all of them:
                        #
                        #   log            4 consolidate: 30.3 min
                        #   _run_metrics.md   (no such row)
                        #   run_seconds    174.9 min, against 205.2 wall clock
                        #
                        # Every run ever published has understated itself by the
                        # length of its last step, which for a consolidate step
                        # is half an hour. On the Rust run it is why
                        # run_seconds reads 5h18m for something that took
                        # closer to six hours.
                        #
                        # One mark here gives that step its end. This mark also
                        # becomes the start of a row covering the artifact
                        # pushes themselves, which the Summary closes.
                        await _mark("4.9 report artifacts")
                        def _yml_line(k, v):
                            if v == "" or v is None:
                                v = "null"
                            return f"{k+':':<18} {v}"
                        _sup = [n.strip() for n in (supplemental_data or "").split(",") if n.strip()]
                        _sup_guidance = [n for n in _sup if n.startswith("audit_guidance:")]
                        _sup_code = [n for n in _sup if not n.startswith("audit_guidance:")]
                        meta_lines = [
                            _yml_line("project", scan_meta["project"]),
                            _yml_line("repo", scan_meta["repo"]),
                            _yml_line("head_sha", scan_meta["head_sha"]),
                            _yml_line("short_sha", scan_meta["short_sha"]),
                            _yml_line("scan_date", scan_meta["scan_date"]),
                            _yml_line("audit_models", "[" + ", ".join(models_list) + "]"),
                            _yml_line("asvs_level", (level or scan_meta["asvs_level_input"] or "L1")),
                            _yml_line("threat_model", tm_url),
                            # ── Security profiling provenance (drop authority) ──
                            _yml_line(
                                "security_model_url",
                                security_model_url if security_model_url else "null",
                            ),
                            _yml_line(
                                "security_model_supplied",
                                "true" if security_model_url else "false",
                            ),
                            _yml_line(
                                "security_profile_file",
                                "_security_profile.md"
                                if ("_security_profile.md" in present_support
                                    or any(k.endswith("_security_profile.md") for k in present_keys))
                                else "null",
                            ),
                            _yml_line(
                                "security_profile_sources",
                                security_profile_sources_line if security_profile_sources_line else "null",
                            ),
                            # ── Audit guidance provenance (SEPARATE category) ──
                            # Guidance is audit_guidance:*; the rest of
                            # supplementalData is code read beside the repo.
                            _yml_line(
                                "audit_guidance_namespaces",
                                ("[" + ", ".join(_sup_guidance) + "]") if _sup_guidance else "null",
                            ),
                            _yml_line(
                                "audit_guidance_supplied",
                                "true" if _sup_guidance else "false",
                            ),
                            _yml_line(
                                "supplemental_code_namespaces",
                                ("[" + ", ".join(_sup_code) + "]") if _sup_code else "null",
                            ),
                            # Which guidance the run had: the source chosen,
                            # the memory entries and digest version loaded,
                            # so a report traces back to its guidance.
                            _yml_line("guidance_source", guidance_used["source"]),
                            _yml_line("guidance_memory_entries",
                                      "[" + ", ".join(guidance_used["entries"]) + "]"
                                      if guidance_used["entries"] else "[]"),
                            _yml_line("guidance_digest", guidance_used["digest"] or "null"),
                            _yml_line("guidance_earlier_decisions", guidance_used["dismissed"]),
                            # Source files some domain was given to read, after
                            # the coverage step (discovery's own count first).
                            _yml_line("source_files_audited",
                                      f"{_coverage['after']} of {_coverage['auditable']} "
                                      f"(discovery listed {_coverage['before']}; coverage {_coverage['mode']})"
                                      if _coverage else "null"),
                            _yml_line("source_files_read",
                                      "{whole} in full, {part} in part, {declarations} by declarations, "
                                      "{unread} not read, of {auditable}".format(**_reading_summary())
                                      if _reading_summary() else "null"),
                            _yml_line("findings_withdrawn", len(_withdrawn_lines)),
                            _yml_line("findings_total", ftotal),
                            _yml_line("patches_proposed",
                                      patches_summary.get("patches", 0) if patches_done else "null"),
                            _yml_line("patches_disputed",
                                      patches_summary.get("disputed", 0) if patches_done else "null"),
                            _yml_line("audit_phase_seconds",
                                      f"{_step_seconds('3 audit'):.0f}" if _step_seconds("3 audit") else "null"),
                            # Wall clock from the first mark, not a sum of the
                            # rows. Summing rows can only ever total the steps
                            # that have an end boundary, which is what made
                            # this undercount in the first place; measuring the
                            # elapsed time cannot lose a step however the marks
                            # are paired.
                            _yml_line("run_seconds",
                                      f"{_time.monotonic() - _marks[0]['t']:.0f}"
                                      if _marks else "null"),
                            _yml_line("heavy_prefix_cache_hit_rate", _heavy_rate_line()),
                            _yml_line("supporting_files", "[" + ", ".join(sorted(present_support)) + "]"),
                            _yml_line("sanity_check", "PENDING"),
                            _yml_line("sanity_checked_by", "UNSET"),
                            _yml_line("sanity_check_date", "UNSET"),
                        ]
                        meta_yaml = "\n".join(meta_lines) + "\n"

                        push_res = await gofannon_client.call(
                            agent_name="asvs_push_github",
                            input_dict={
                                "inputText": "\n".join([
                                    f"repo: {push_repo}",
                                    f"token: {push_token}",
                                    f"directory: {push_directory}",
                                    f"filename: metadata.yml",
                                    f"source: {source_id}",
                                ]),
                                "fileContents": meta_yaml,
                            },
                        )
                        print(f"  metadata.yml written to {push_directory}/", flush=True)

                        # Per-step timings and serving counters, beside the
                        # reports they describe. Best-effort like metadata.yml.
                        try:
                            await gofannon_client.call(
                                agent_name="asvs_push_github",
                                input_dict={
                                    "inputText": "\n".join([
                                        f"repo: {push_repo}",
                                        f"token: {push_token}",
                                        f"directory: {push_directory}",
                                        "filename: _run_metrics.md",
                                        f"source: {source_id}",
                                    ]),
                                    "fileContents": _metrics_report(),
                                },
                            )
                            print(f"  _run_metrics.md written to {push_directory}/", flush=True)
                        except Exception as _me:
                            print(f"  WARNING: _run_metrics.md write failed "
                                  f"({type(_me).__name__}: {_me})", flush=True)

                        # ---- Touchstone: grade this run against people's labels ----
                        # Last step, after metadata.yml. Reads the structured
                        # findings and the Triage decisions in memory (read-only);
                        # writes its touchstone_runs:{repo} namespace and one
                        # touchstone:verdict entry. Its verdict comes back in this agent's result,
                        # which Governor keeps on the run record and shows on the
                        # Run page. Off unless TOUCHSTONE_SCORE=true; never fails
                        # the run.
                        if str(os.environ.get("TOUCHSTONE_SCORE", "")).strip().lower() in ("1", "true", "yes", "on"):
                            try:
                                _ts_resp = await gofannon_client.call(
                                    agent_name="asvs_touchstone_score",
                                    input_dict={"inputText": json.dumps({
                                        "repo": repo_owner_name,
                                        "sha": commit_hash,
                                        "reports_namespace": filtered_reports_namespace,
                                        "metadata_yaml": meta_yaml,
                                        "run_health": _run_health,
                                        "memory_on": bool(_MEMORY_FLAG),
                                        # Only Triage decisions made before this
                                        # scan started count as answers.
                                        "scan_started": scan_meta.get("scan_date"),
                                        # The scan's source, to check names findings mention.
                                        "code_namespace": code_namespace,
                                    })},
                                )
                                _ts_out = json.loads((_ts_resp or {}).get("outputText") or "{}")
                                if _ts_out.get("error") or _ts_out.get("skipped"):
                                    print(f"  Touchstone: {_ts_out.get('error') or _ts_out.get('skipped')}", flush=True)
                                else:
                                    _touchstone_verdict = _ts_out.get("touchstone")
                                    print(f"  {_ts_out.get('summary')}", flush=True)
                            except Exception as _te:
                                print(f"  WARNING: Touchstone call failed "
                                      f"({type(_te).__name__}: {_te}); run otherwise OK", flush=True)
                    except Exception as e:
                        print(f"  WARNING: metadata.yml write failed "
                              f"({type(e).__name__}: {e}); run otherwise OK", flush=True)
            except Exception as e:
                # Some exception types stringify to empty (e.g. some httpx errors).
                # Surface the type name and full traceback so the failure is
                # diagnosable from logs alone.
                import traceback
                err_type = type(e).__name__
                err_msg = str(e) or "(no message)"
                tb = traceback.format_exc()
                print(f"  Consolidation FAILED: {err_type}: {err_msg}", flush=True)
                print(f"  Traceback:\n{tb}", flush=True)
                failures.append(f"consolidation: {err_type}: {err_msg}")

        # =============================================================
        # Summary
        # =============================================================
        await _mark("run complete")
        for _n, _secs, _d in _step_rows():
            _extra = ""
            for _tier, _one in sorted(_d.items()):
                if _one.get("_reset"):
                    _extra += f"  {_tier}: counters reset"
                    continue
                _hr = _hit_rate(_one)
                _extra += (f"  {_tier}: cache {100*_hr:.0f}%" if _hr is not None else f"  {_tier}: cache n/a")
                if _one.get("num_preemptions_total"):
                    _extra += f", preempt +{_one['num_preemptions_total']:.0f}"
            print(f"  [timing] {_n}: {_secs/60:.1f} min{_extra}", flush=True)

        print(f"\n{'='*60}\nComplete: {len(successes)} succeeded, {len(failures)} failed", flush=True)
        print(f"  Reports: {output_repo}/{output_directory}/", flush=True)
        if failures:
            for f in failures[:20]:
                print(f"  - {f}", flush=True)
            if len(failures) > 20:
                print(f"  ... and {len(failures) - 20} more failures", flush=True)
        for _t in _bg_tasks:
            try:
                await _t
            except Exception as _be:
                print(f"  WARNING: background task failed ({type(_be).__name__}: {_be})",
                      flush=True)
        # A short summary, not the report: the report is in GitHub (and its
        # findings in memory), and Governor stores whatever is returned here
        # with the run. all_outputs (every section's report text) made runs
        # too big to store.
        _sl = [f"ASVS scan of {locals().get('repo_owner_name') or source_repo} @ {commit_hash}"]
        _rh = _run_health or {}
        _sl.append(f"Sections: {_rh.get('sections', len(successes) + len(failures))} audited, "
                   f"{len(successes)} succeeded, {len(failures)} failed"
                   + (f"; run marked broken ({'; '.join(_rh.get('reasons') or [])})"
                      if _rh.get("broken") else ""))
        if _run_summary["findings"] is None:
            _sl.append("Findings: no consolidated findings (consolidation did not finish)")
        else:
            _order = ["Critical", "High", "Medium", "Low", "Info", "Informational"]
            _bs = _run_summary["by_severity"]
            _parts = [f"{k} {_bs[k]}" for k in _order if _bs.get(k)]
            _parts += [f"{k} {v}" for k, v in sorted(_bs.items()) if k not in _order and v]
            _sl.append(f"Findings: {_run_summary['findings']}"
                       + (f" ({', '.join(_parts)})" if _parts else ""))
        _sl.append(f"Report: {output_repo}/{output_directory}/")
        _xr = _run_summary["cross_reference"]
        if _xr:
            _sl.append(f"Cross-reference: {_xr.get('tracked', 0)} tracked, "
                       f"{_xr.get('addressed', 0)} addressed by open PR, "
                       f"{_xr.get('fixed', 0)} closed as completed, "
                       f"{_xr.get('rejected', 0)} closed as not planned, "
                       f"{_xr.get('unaddressed', 0)} unmatched")
        if not _MEMORY_FLAG:
            _sl.append("Memory: off (ASVS_MEMORY)")
        elif _rh.get("broken"):
            _sl.append("Memory: nothing written; compare's memory writes were skipped "
                       "because the run is broken")
        elif _run_summary["memory_written"] is None:
            _sl.append("Memory: no cross-reference result, so no findings written")
        else:
            _sl.append(f"Memory: {_run_summary['memory_written']} new finding(s) written, "
                       f"{_run_summary['memory_seen_again']} found again")
        if _marks:
            _sl.append(f"Wall time: {(_time.monotonic() - _marks[0]['t']) / 60:.0f} min")
        if failures:
            _sl.append("First failures:")
            _sl += [f"  - {str(_f)[:200]}" for _f in failures[:5]]
            if len(failures) > 5:
                _sl.append(f"  ... and {len(failures) - 5} more (see the log)")
        _summary_text = "\n".join(_sl)
        # A guard, in case a failure message is very long.
        try:
            _cap = int(os.environ.get("ASVS_OUTPUT_TEXT_MAX_CHARS") or 4000)
        except ValueError:
            _cap = 4000
        if len(_summary_text) > _cap:
            _summary_text = _summary_text[:_cap] + "\n... (cut; see the log)"
        _final = {"outputText": _summary_text}
        if _run_health:
            _final["run_health"] = _run_health
        # Always present: the workload declares "touchstone" as an output, and
        # Governor warns on every run without it. null when not scored.
        _final["touchstone"] = _touchstone_verdict or None
        return _final
    finally:
        # A run that returned early leaves its background work unfinished;
        # it is best-effort, so stop it rather than leave it running.
        for _t in (locals().get("_bg_tasks") or []):
            try:
                if not _t.done():
                    _t.cancel()
            except Exception:
                pass
        # Put the client back as it was, in case the object outlives this run.
        try:
            if "_orig_call" in locals():
                gofannon_client.call = _orig_call
        except Exception:
            pass
        await http_client.aclose()