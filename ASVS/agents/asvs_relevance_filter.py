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

# asvs_relevance_filter
#
# Runs between asvs_audit/asvs_bundle and asvs_consolidate. Three phases:
#
#   Phase 1 — Project Security Profile (auto-discover, multi-repo aware)
#     Discovers security-policy documents from THREE sources:
#       (a) the source CouchDB namespace — catches anything that was
#           downloaded into the audit's working set (e.g. airflow-core/
#           AGENTS.md, docs/security/*.rst), at any depth.
#       (b) the repo root via the GitHub Contents API — fetches well-known
#           top-level files (SECURITY.md, AGENTS.md, THREATMODEL.md and
#           variants). This is the "multi-repo inheritance" path: when
#           auditing a monorepo subdirectory like apache/airflow/airflow-
#           core, the source namespace only contains files under airflow-
#           core/, so the repo-root SECURITY.md and AGENTS.md would be
#           invisible without this fetch. With a PAT supplied, private
#           repos work too.
#       (c) any explicit audit_guidance:* namespaces passed in.
#     Synthesizes a structured profile via one Opus call, cached by the
#     SHA-256 hash of the input doc set and keyed on owner_repo so the
#     same profile is reused across module audits of the same project.
#
#   Phase 2 — Per-chapter triage with confidence scoring
#     Groups per-section reports by ASVS chapter and batches each chapter
#     into one Opus call. The model returns KEEP / DOWNGRADE / DROP per
#     finding, AND a confidence in {high, medium, low} on each drop.
#     High-confidence drops are silently filtered. Medium/low-confidence
#     drops go to a human review queue artifact.
#
#   Phase 3 — Write artifacts
#     Writes filtered per-section reports to audit-reports-filtered:{...}.
#     Produces four inspectable artifacts:
#       _security_profile.md          — the synthesized profile
#       _filter_drop_log.md           — every drop with reason
#       _suggested_audit_guidance.md  — recurring drop patterns formatted
#                                       as AGENTS.md additions
#       _review_queue.md              — low-confidence drops for human review
#
#   Phase 4 — Push artifacts to private repo (optional)
#     If private_repo + pat are supplied, the four _*.md artifacts are also
#     written to {private_repo}/{output_directory}/ via the GitHub Contents
#     API, matching asvs_push_github's convention. Filtered per-section
#     reports stay in CouchDB only.

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx


async def run(input_dict, tools):
    mcpc = {url: RemoteMCPClient(remote_url=url) for url in tools.keys()}
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(connect=15.0, read=60.0, write=60.0, pool=60.0),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        transport=httpx.AsyncHTTPTransport(retries=3),
    )
    try:
        import json
        import os
        import re
        import base64
        import hashlib
        import fnmatch
        import asyncio as _asyncio

        # ─── parse inputText (multiline key:value) ───────────────────
        input_text = input_dict.get("inputText", "") or ""
        fields = {}
        for line in input_text.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            k, _, v = line.partition(":")
            fields[k.strip().lower()] = v.strip()

        owner_repo = fields.get("owner_repo") or fields.get("repository") or ""
        pat = fields.get("pat") or fields.get("token") or fields.get("github_token") or ""
        private_repo = fields.get("private_repo") or ""
        reports_namespace = fields.get("reports_namespace") or ""
        source_namespace = fields.get("source_namespace") or ""
        output_directory = fields.get("output_directory") or ""
        # source_id is used in commit subjects so apache commits@ mailing
        # list digests can be grepped by audited target. Format matches
        # what the orchestrator uses for its own pushes:
        # "owner/repo[/path] @ commit_hash". Fall back to owner_repo if
        # not passed (older orchestrators) so the filter still works.
        source_id = fields.get("source_id") or owner_repo or "unknown"
        guidance_raw = fields.get("audit_guidance_namespaces") or ""
        # Pre-built security profile namespace from the Step 1.5 agent. When set
        # and populated, the filter READS the already-synthesized profile instead
        # of rebuilding it here. Absent -> the filter builds it itself (fallback).
        security_profile_ns_in = (
            fields.get("security_profile_namespaces")
            or fields.get("security_profile_namespace")
            or ""
        ).strip()
        # Explicit pointer to the project's canonical security/threat-model
        # document. Pattern-based discovery only finds docs whose PATH and
        # EXTENSION match a known shape; a project that keeps its threat model
        # somewhere unusual (Camel: docs/user-manual/modules/ROOT/pages/
        # security-model.adoc) would otherwise have it silently omitted and the
        # profile built from whatever else happened to match. Accepts several
        # spellings because the orchestrator and operators have used both.
        security_model_url = (
            fields.get("security_model_url")
            or fields.get("securitymodelurl")
            or fields.get("security_profile_url")
            or fields.get("securityprofileurl")
            or fields.get("threat_model_url")
            or ""
        )
        try:
            batch_max_chars = int(fields.get("batch_max_chars") or "120000")
        except ValueError:
            batch_max_chars = 120000

        guidance_namespaces = [s.strip() for s in guidance_raw.split(",") if s.strip()]
        # only_passes: triage just these passes' reports and stop -- no
        # filtered reports, no artifacts. The orchestrator calls this for
        # each discovery domain as soon as its bundles finish, so triage runs
        # beside the rest of the audit; the full call at Step 3.7 then reuses
        # every report triaged this way and only writes the results.
        only_passes = {s.strip() for s in (fields.get("only_passes") or "").split(",") if s.strip()}

        if not reports_namespace:
            return {"outputText": "Error: reports_namespace is required"}
        if not source_namespace:
            return {"outputText": "Error: source_namespace is required"}
        if not output_directory:
            output_directory = reports_namespace.split(":", 1)[-1]

        owner_repo_root = "/".join(owner_repo.split("/", 2)[:2]) if owner_repo else ""

        # Validate guidance namespaces against the repo being audited.
        # Bug observed in production: a stale supplementalData value
        # carried airflow's audit_guidance namespace into a log4net
        # audit, so airflow's "DAG authors are trusted" policy was
        # applied to a .NET logging library and dropped legitimate
        # findings. Reject any audit_guidance:{project} namespace
        # whose project component doesn't match either the repo org
        # or its basename. Org-level guidance (audit_guidance:apache)
        # is allowed for any apache/* repo; project-level guidance
        # (audit_guidance:airflow) is allowed only for the airflow
        # repo and its subdirectories. Non-audit_guidance namespaces
        # (e.g. project-specific data namespaces) pass through
        # unchecked since they aren't subject to this convention.
        rejected_guidance_namespaces = []
        if owner_repo_root:
            org_part, _, base_part = owner_repo_root.partition("/")
            allowed_projects = {p for p in (org_part, base_part) if p}
            kept = []
            for gns in guidance_namespaces:
                if not gns.startswith("audit_guidance:"):
                    kept.append(gns)
                    continue
                project = gns.split(":", 1)[1]
                # The orchestrator's memory guidance for this run is
                # audit_guidance:memory:{owner/repo}@{commit}; it is this
                # repo's when the owner/repo is.
                if project.startswith("memory:"):
                    project_ok = project[len("memory:"):].split("@", 1)[0] == owner_repo_root
                else:
                    project_ok = project in allowed_projects
                if project_ok:
                    kept.append(gns)
                else:
                    rejected_guidance_namespaces.append((gns, project))
            if rejected_guidance_namespaces:
                print(
                    f"[filter] WARN: rejected "
                    f"{len(rejected_guidance_namespaces)} guidance "
                    f"namespace(s) whose project does not match "
                    f"repo {owner_repo_root} "
                    f"(allowed projects: {sorted(allowed_projects)}):"
                )
                for gns, project in rejected_guidance_namespaces:
                    print(
                        f"[filter]   - {gns} (project={project}) — "
                        f"likely guidance from a different project. "
                        f"If intentional, rename the namespace to "
                        f"match this repo, or set "
                        f"supplementalData=audit_guidance:{base_part} "
                        f"in the orchestrator input."
                    )
            guidance_namespaces = kept

        print(f"[filter] owner_repo={owner_repo} (root={owner_repo_root})")
        print(f"[filter] reports_namespace={reports_namespace}")
        print(f"[filter] source_namespace={source_namespace}")
        print(f"[filter] guidance_namespaces={guidance_namespaces}")
        print(f"[filter] output_directory={output_directory}")
        print(f"[filter] private_repo={private_repo or '(none)'}")
        print(f"[filter] pat={'set' if pat else 'not set'}")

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

        AGENT_NAME = "asvs_relevance_filter"
        _resolved, _extras = _load_tiers(
            ("MEDIUM",),
            ("ASVS_FILTER_SCORE_MAX_TOKENS", "ASVS_FILTER_SCORE_REASONING",
             "ASVS_FILTER_SCORE_TIMEOUT",
             "ASVS_FILTER_PROFILE_MAX_TOKENS", "ASVS_FILTER_PROFILE_REASONING",
             "ASVS_FILTER_PROFILE_TIMEOUT",
             "ASVS_FILTER_TRIAGE_MAX_TOKENS", "ASVS_FILTER_TRIAGE_REASONING",
             "ASVS_FILTER_TRIAGE_TIMEOUT",
             "ASVS_FILTER_CONCURRENCY"),
        )
        tier = _make_tier(_resolved)

        # This agent's three call sites do not match any single tier: they run
        # three different (effort, max_tokens, timeout) shapes. Rather than
        # invent a fourth tier for one agent, each site is an explicit named
        # override off MEDIUM.
        SCORE = tier("MEDIUM",
                     max_tokens=int(_extras["ASVS_FILTER_SCORE_MAX_TOKENS"]),
                     reasoning_effort=_extras["ASVS_FILTER_SCORE_REASONING"],
                     timeout=int(_extras["ASVS_FILTER_SCORE_TIMEOUT"]))
        PROFILE = tier("MEDIUM",
                       max_tokens=int(_extras["ASVS_FILTER_PROFILE_MAX_TOKENS"]),
                       reasoning_effort=_extras["ASVS_FILTER_PROFILE_REASONING"],
                       timeout=int(_extras["ASVS_FILTER_PROFILE_TIMEOUT"]))
        TRIAGE = tier("MEDIUM",
                      max_tokens=int(_extras["ASVS_FILTER_TRIAGE_MAX_TOKENS"]),
                      reasoning_effort=_extras["ASVS_FILTER_TRIAGE_REASONING"],
                      timeout=int(_extras["ASVS_FILTER_TRIAGE_TIMEOUT"]))
        FILTER_CONCURRENCY = int(_extras["ASVS_FILTER_CONCURRENCY"])

        source_ns = data_store.use_namespace(source_namespace)
        reports_ns = data_store.use_namespace(reports_namespace)
        filtered_ns_name = f"audit-reports-filtered:{output_directory}"
        filtered_ns = data_store.use_namespace(filtered_ns_name)
        cache_key_scope = owner_repo_root or output_directory
        cache_ns = data_store.use_namespace(f"relevance-filter-cache:{cache_key_scope}")

        # ═══ helpers ═══════════════════════════════════════════════════

        def _read_ns_value(ns, key):
            try:
                v = ns.get(key)
            except Exception:
                return None
            if v is None:
                return None
            if isinstance(v, dict):
                return v.get("report") or v.get("content") or v.get("body") or json.dumps(v)
            return v if isinstance(v, str) else str(v)

        def _repair_truncated_json(text):
            """Close a JSON object cut off mid-answer, or return None.

            An answer that ran out of output budget is still mostly good data;
            closing the open string and brackets recovers every complete
            element before the cut instead of discarding the lot.
            """
            if not isinstance(text, str):
                return None
            start = text.find("{")
            if start < 0:
                return None
            body = text[start:]
            in_str, esc, stack = False, False, []
            for ch in body:
                if esc:
                    esc = False
                    continue
                if ch == "\\" and in_str:
                    esc = True
                    continue
                if ch == '"':
                    in_str = not in_str
                    continue
                if in_str:
                    continue
                if ch in "{[":
                    stack.append(ch)
                elif ch in "}]":
                    if stack:
                        stack.pop()
            if not stack and not in_str:
                return None            # not truncated; the extractor handles it
            mended = body + ('"' if in_str else "")
            # drop a dangling key or comma so the close is parseable
            mended = re.sub(r',\s*("(?:[^"\\]|\\.)*"\s*:?\s*)?$', "", mended.rstrip())
            for ch in reversed(stack):
                mended += "}" if ch == "{" else "]"
            try:
                json.loads(mended)
            except Exception:
                return None
            return mended

        # Same as asvs_consolidate's; test_extract_json checks they match.
        def _repair_json_text(text):
            """Make near-JSON parse: fix what models get wrong inside strings.

            Walks the text tracking string state. Inside a string: a backslash
            that doesn't start a valid JSON escape is doubled (\\d -> \\\\d);
            raw newlines, tabs and other control characters are escaped; and a
            quote is taken as the closing quote only when the next non-space
            character is one of , : } ] -- otherwise it is an unescaped inner
            quote and is escaped. Outside strings the text is unchanged. Not
            a general JSON repairer: an answer cut off mid-object stays broken.
            """
            out = []
            in_str = False
            i, n = 0, len(text)
            while i < n:
                ch = text[i]
                if not in_str:
                    out.append(ch)
                    in_str = ch == '"'
                    i += 1
                    continue
                if ch == '\\':
                    nxt = text[i + 1] if i + 1 < n else ''
                    if nxt and nxt in '"\\/bfnrt':
                        out.append(ch + nxt)
                        i += 2
                    elif nxt == 'u' and re.match(r'[0-9a-fA-F]{4}', text[i + 2:i + 6]):
                        out.append(text[i:i + 6])
                        i += 6
                    else:
                        out.append('\\\\')
                        i += 1
                    continue
                if ch == '"':
                    j = i + 1
                    while j < n and text[j] in ' \t\r\n':
                        j += 1
                    if j >= n or text[j] in ',:}]':
                        out.append(ch)
                        in_str = False
                    else:
                        out.append('\\"')
                    i += 1
                    continue
                if ch == '\n':
                    out.append('\\n')
                elif ch == '\r':
                    out.append('\\r')
                elif ch == '\t':
                    out.append('\\t')
                elif ord(ch) < 0x20:
                    out.append('\\u%04x' % ord(ch))
                else:
                    out.append(ch)
                i += 1
            return ''.join(out)

        def _extract_json_object(text):
            if not text:
                return None
            depth = 0
            start = -1
            in_str = False
            esc = False
            for i, ch in enumerate(text):
                if esc:
                    esc = False
                    continue
                if ch == "\\":
                    esc = True
                    continue
                if ch == '"' and not esc:
                    in_str = not in_str
                    continue
                if in_str:
                    continue
                if ch == "{":
                    if depth == 0:
                        start = i
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0 and start != -1:
                        return text[start:i + 1]
            return None

        async def _fetch_github_file(owner_repo_norm, path):
            """Fetch a file from the GitHub Contents API. Returns content or None.

            Works for private repos when pat is set. Accept:
            application/vnd.github.raw returns raw file body directly.
            """
            if not owner_repo_norm:
                return None
            url = f"https://api.github.com/repos/{owner_repo_norm}/contents/{path}"
            headers = {"Accept": "application/vnd.github.raw"}
            if pat:
                headers["Authorization"] = f"Bearer {pat}"
                headers["X-GitHub-Api-Version"] = "2022-11-28"
            try:
                resp = await http_client.get(url, headers=headers)
                if resp.status_code == 200:
                    return resp.text
                if resp.status_code == 404:
                    return None
                print(f"[filter]   GitHub fetch {path}: HTTP {resp.status_code}")
                return None
            except Exception as e:
                print(f"[filter]   GitHub fetch {path} failed: {e}")
                return None

        async def _push_to_private_repo(path, content, commit_message):
            """Create or update a file in the private repo via Contents API."""
            if not private_repo or not pat:
                return False
            url = f"https://api.github.com/repos/{private_repo}/contents/{path}"
            headers = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {pat}",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            existing_sha = None
            try:
                resp = await http_client.get(url, headers=headers)
                if resp.status_code == 200:
                    try:
                        existing_sha = resp.json().get("sha")
                    except Exception:
                        pass
            except Exception:
                pass

            payload = {
                "message": commit_message,
                "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            }
            if existing_sha:
                payload["sha"] = existing_sha

            try:
                resp = await http_client.put(url, headers=headers, json=payload)
                if resp.status_code in (200, 201):
                    return True
                print(f"[filter]   private-repo push {path}: HTTP {resp.status_code} {(resp.text or '')[:200]}")
            except Exception as e:
                print(f"[filter]   private-repo push {path} failed: {e}")
            return False

        def _format_finding_md(f):
            fid = f.get("finding_id") or f.get("id") or f.get("original_id") or ""
            title = f.get("title", "(untitled)")
            severity = f.get("severity", "Medium")
            cwe = f.get("cwe") or ""
            asvs = f.get("asvs_section") or f.get("asvs") or ""
            files = f.get("affected_files") or f.get("files") or []
            desc = f.get("description") or ""
            remed = f.get("recommended_remediation") or f.get("remediation") or ""

            lines = [f"### {fid + ': ' if fid else ''}{title}", ""]
            lines.append(f"**Severity:** {severity}  ")
            if cwe:
                lines.append(f"**CWE:** {cwe}  ")
            if asvs:
                lines.append(f"**ASVS:** {asvs}  ")
            if files:
                parts = []
                for x in files:
                    if isinstance(x, dict):
                        path_ = x.get("file") or x.get("path") or ""
                        line_ = x.get("line")
                        parts.append(f"{path_}:{line_}" if line_ else path_)
                    else:
                        parts.append(str(x))
                lines.append(f"**Files:** {', '.join(parts)}  ")
            lines.append("")
            lines.append(f"**Description:** {desc}")
            lines.append("")
            lines.append(f"**Recommended Remediation:** {remed}")
            lines.append("")
            lines.append("---")
            lines.append("")
            return "\n".join(lines)

        # CARRY THE COVERAGE CAVEAT ACROSS THE REBUILD.
        #
        # asvs_bundle marks every section of a bundle that lost a HEAVY batch:
        #
        #     > **WARNING: ANALYSIS INCOMPLETE -- 1 of 4 analysis batches
        #     > failed.** The files in the failed batch(es) were NOT analyzed.
        #
        # It is the one thing in the pipeline that distinguishes "no findings,
        # verified" from "no findings, because that code was never read". And
        # _rebuild_report_md below rebuilds the body from the structured
        # findings, so it was thrown away on every report the filter touched.
        #
        # On run 0cf3cf6 that marker was set on 203 of 343 sections and reached
        # none of them: the published report said "Pipeline-failure sections:
        # 0" and carried no caveat at all, which is the single reason that run
        # is not safe to hand to anyone.
        #
        # Lift the leading block-quote run that carries the marker and put it
        # back on top of the rebuilt report, verbatim. The filter has no
        # business editing a coverage statement -- only preserving it.
        _COVERAGE_MARKER = "ANALYSIS INCOMPLETE"

        def _coverage_banner(raw):
            """The coverage caveat from the pre-filter report, or ""."""
            if raw is None:
                return ""
            if isinstance(raw, dict):
                body = (raw.get("report") or raw.get("content")
                        or raw.get("body") or "")
            else:
                body = raw if isinstance(raw, str) else str(raw)
            if not body or _COVERAGE_MARKER not in body[:2000]:
                return ""
            # The marker sits inside a contiguous run of '>' lines at the top.
            lines, keep = body.split("\n"), []
            for ln in lines:
                if ln.startswith(">"):
                    keep.append(ln)
                elif keep:
                    break
                elif ln.strip():
                    break          # prose before any quote: not our banner
            block = "\n".join(keep)
            return block + "\n\n" if _COVERAGE_MARKER in block else ""

        def _rebuild_report_md(section_id, new_status, kept, dropped, promoted):
            parts = [
                f"# ASVS {section_id} Audit Report",
                "",
                "*This report has been processed by asvs_relevance_filter against the project security profile.*",
                "",
                f"**ASVS Status:** {new_status or 'Unknown'}",
                "",
                "## Findings",
                "",
            ]
            if kept:
                for f in kept:
                    parts.append(_format_finding_md(f))
            else:
                parts.append("*No findings remain after relevance filtering.*")
                parts.append("")

            if promoted:
                parts.append("## Positive Controls (promoted from dropped findings)")
                parts.append("")
                for p in promoted:
                    ctrl = p.get("control") or p.get("description") or ""
                    src = p.get("source") or ""
                    parts.append(f"- **{ctrl}**" + (f" *(source: {src})*" if src else ""))
                parts.append("")

            if dropped:
                parts.append("## Dropped Findings (filtered out)")
                parts.append("")
                parts.append("These findings were dropped because they fall outside the project's documented threat model. See `_filter_drop_log.md` for the full reason set.")
                parts.append("")
                for d in dropped:
                    fid = d.get("original_id") or d.get("id") or "?"
                    title = d.get("title", "?")
                    sev = d.get("severity", "?")
                    reason = d.get("reason", "?")
                    conf = d.get("confidence", "?")
                    parts.append(f"- ~~{fid}: {title}~~ *(was {sev}, confidence {conf})* — {reason}")
                parts.append("")

            return "\n".join(parts)

        def _build_drop_log_md(entries, profile_hash):
            lines = [
                "# Relevance Filter Drop Log",
                "",
                f"**Total dropped:** {len(entries)}",
                f"**Profile hash:** `{profile_hash}`",
                "",
            ]
            if not entries:
                lines.append("*No findings dropped.*")
                return "\n".join(lines)

            by_reason = {}
            for e in entries:
                by_reason.setdefault(e["reason"], []).append(e)

            lines.append("## Drops grouped by reason")
            lines.append("")
            for reason, group in sorted(by_reason.items(), key=lambda kv: -len(kv[1])):
                lines.append(f"### {reason}")
                lines.append(f"*{len(group)} finding(s)*")
                lines.append("")
                for e in group:
                    lines.append(
                        f"- **{e['section']}** {e['finding_id']} "
                        f"({e['severity']}, confidence {e['confidence']}): {e['title']}"
                    )
                lines.append("")
            return "\n".join(lines)

        async def _build_suggested_guidance_md(entries, min_cluster=3, known_guidance_filenames=None):
            """Cluster drop reasons by underlying policy via LLM, then
            format the recurring patterns into actionable AGENTS.md /
            SECURITY.md suggestions.

            Replaces the previous exact-string grouping which missed
            semantically-identical reasons that were lexically different.
            On one run a "dev-only, production auth delegated to the
            deployer" pattern recurred 10+ times across chapters 6 and 7 —
            but each call paraphrased it slightly differently
            ("self-documented dev-only", "not intended for production",
            "production auth delegated"...), so exact-string grouping saw
            10+ singleton reasons and the suggestion file came out empty.
            One LLM clustering call recovers the underlying pattern.
            """
            header = [
                "# Suggested Audit Guidance Additions",
                "",
                "*Drop patterns that recurred at least "
                f"{min_cluster} time(s) in this run, clustered by underlying policy "
                "basis. Consider codifying these into your project's "
                "AGENTS.md / SECURITY.md / threat-model docs so future runs "
                "catch them at audit-time, not just at filter-time.*",
                "",
            ]

            # CITATION-AWARE SPLIT: drops that already cite an existing
            # audit_guidance file by name are NOT inferred gaps — they
            # are guidance working as intended. On the May 19 airflow-
            # core run the filter dropped 8 findings explicitly citing
            # delegated_infrastructure_controls.md, then this function
            # suggested uploading that exact file as "new" guidance.
            # Split entries into cited vs inferred; cluster only the
            # inferred ones; surface the cited ones in a separate
            # diagnostic section so the operator can confirm existing
            # guidance is doing work.
            #
            # The triage LLM writes citations in two forms:
            #   (a) full namespace: audit_guidance:airflow::foo.md
            #   (b) bare filename:  foo.md
            # The explicit form is unambiguous. The bare form is
            # ambiguous (could mention any .md file), so we only treat
            # it as a citation when the basename is in
            # known_guidance_filenames — i.e. it's actually one of the
            # uploaded guidance docs in Phase 1's policy doc set.
            # The namespace may itself hold colons (audit_guidance:memory:o/r@sha).
            citation_re = re.compile(r"audit_guidance:\S+?::([\w_.\-]+\.md)")
            known_filenames = set(known_guidance_filenames or ())
            bare_filename_re = None
            if known_filenames:
                # word-bounded match on any known filename
                escaped = "|".join(re.escape(n) for n in known_filenames)
                bare_filename_re = re.compile(
                    r"(?<![\w./:])(" + escaped + r")(?![\w])"
                )
            cited_entries = []
            inferred_entries = []
            cited_by_file = {}
            for e in entries:
                reason = e.get("reason") or ""
                matched_files = set(citation_re.findall(reason))
                if bare_filename_re is not None:
                    matched_files.update(bare_filename_re.findall(reason))
                if matched_files:
                    cited_entries.append(e)
                    for fname in matched_files:
                        cited_by_file.setdefault(fname, []).append(e)
                else:
                    inferred_entries.append(e)

            def _codified_section_lines():
                if not cited_by_file:
                    return []
                out = [
                    "",
                    "## Already-codified patterns confirmed working",
                    "",
                    "*These drops cited an existing audit_guidance file by "
                    "name. The filter is working as intended for these "
                    "patterns — no new guidance needed. Listed here as a "
                    "sanity check that uploaded policy docs are being "
                    "applied.*",
                    "",
                ]
                for fname, drops in sorted(
                    cited_by_file.items(), key=lambda x: -len(x[1])
                ):
                    out.append(f"### {len(drops)}×: cited `{fname}`")
                    out.append("")
                    secs = sorted({d.get("section", "?") for d in drops})
                    if secs:
                        out.append(f"**ASVS sections:** {', '.join(secs)}")
                        out.append("")
                return out

            if not entries:
                return "\n".join(header + ["*No drops in this run.*"])
            if len(inferred_entries) < min_cluster:
                msg = (
                    f"*Only {len(inferred_entries)} inferred drops (drops "
                    f"not citing existing guidance files) — too few to "
                    f"cluster. {len(cited_entries)} drops cited existing "
                    f"audit_guidance files and were excluded from "
                    f"suggestion clustering.*"
                )
                return "\n".join(
                    header + [msg] + _codified_section_lines()
                )

            drops_for_prompt = [
                {
                    "section": e.get("section", ""),
                    "finding_id": e.get("finding_id", ""),
                    "title": (e.get("title") or "")[:200],
                    "reason": (e.get("reason") or "")[:600],
                }
                for e in inferred_entries
            ]

            prompt = (
                "You are clustering security audit drop reasons — short LLM-written "
                "justifications for why particular findings were dropped as out-of-"
                "scope or already-mitigated. The same underlying project policy gets "
                "paraphrased differently each time it is written, so naive text "
                "grouping misses real clusters. Your job is to recover the underlying "
                "policies and count how many drops cite each.\n\n"
                f"Cluster size threshold: {min_cluster} (omit smaller clusters).\n\n"
                "Drops:\n"
                f"{json.dumps(drops_for_prompt, indent=2)}\n\n"
                f"For each cluster with at least {min_cluster} drops, return:\n"
                "  - label: 1-line summary of the underlying policy\n"
                "  - count: number of drops in this cluster\n"
                "  - sections: list of ASVS section IDs in this cluster (e.g. "
                "[\"6.2.1\", \"6.3.2\"])\n"
                "  - example_titles: 3-5 distinctive finding titles from the cluster\n"
                "  - suggested_guidance: a 1-2 sentence policy statement that, if "
                "added to AGENTS.md / SECURITY.md, would let future audit runs "
                "treat this class of issue as out-of-scope at audit-time. Write in "
                "the project's voice (e.g. \"This project delegates X to Y because "
                "Z\" or \"This project considers X out of scope because Y\"). Do "
                "NOT reference the audit pipeline — the guidance is for the "
                "project's own docs.\n\n"
                "Return ONLY a valid JSON object with the shape:\n"
                "{ \"clusters\": [ { \"label\": str, \"count\": int, "
                "\"sections\": [str], \"example_titles\": [str], "
                "\"suggested_guidance\": str } ] }\n"
                "Order clusters by count descending. Omit clusters smaller than the "
                "threshold. If no cluster meets the threshold, return "
                "{ \"clusters\": [] }."
            )

            # The clustering answer restates every cluster's sections, titles
            # and suggested guidance, so it outgrew the scoring tier's budget:
            # on run 2026-09-29 it was cut mid-string and the whole artifact
            # was replaced by raw output. Give it room, and repair a cut answer
            # rather than discarding it.
            _cluster_params = dict(SCORE["params"] or {})
            _cluster_params["max_tokens"] = max(int(_cluster_params.get("max_tokens") or 0), 16000)
            try:
                raw, _ = await call_llm(
                    provider=SCORE["provider"],
                    model=SCORE["model"],
                    messages=[{"role": "user", "content": prompt}],
                    parameters=_cluster_params,
                    timeout=SCORE["timeout"], **_stream_kw(SCORE))
            except Exception as e:
                return "\n".join(header + [
                    f"*Clustering pass failed: {type(e).__name__}: {e}.*",
                    "*See `_filter_drop_log.md` for full distribution; manual review needed.*",
                ])

            obj_text = _extract_json_object(raw) or _repair_truncated_json(raw)
            if not obj_text:
                return "\n".join(header + [
                    "*Clustering pass returned no parseable JSON. See "
                    "`_filter_drop_log.md` for full distribution.*",
                    "",
                    "Raw LLM output (first 1000 chars):",
                    "",
                    "```",
                    (raw[:1000] if isinstance(raw, str) else str(raw)[:1000]),
                    "```",
                ])

            try:
                parsed = json.loads(obj_text)
            except json.JSONDecodeError as e:
                return "\n".join(header + [
                    f"*Clustering pass JSON parse failed: {e}.*",
                    "*See `_filter_drop_log.md` for full distribution.*",
                ])

            clusters = parsed.get("clusters", []) if isinstance(parsed, dict) else []
            if not clusters:
                msg = (
                    f"*No clusters of size >= {min_cluster} found among "
                    f"{len(inferred_entries)} inferred drops. "
                    f"{len(cited_entries)} additional drops cited existing "
                    f"audit_guidance files. See `_filter_drop_log.md` for "
                    f"the long tail.*"
                )
                return "\n".join(
                    header + [msg] + _codified_section_lines()
                )

            lines = list(header) + ["## Recurring drop clusters", ""]
            for c in clusters:
                label = c.get("label", "(no label)")
                count = c.get("count", 0)
                # The LLM returns sections per-drop in cluster order, so
                # the same section id can appear multiple times when
                # multiple findings under that section cluster together
                # (observed: "2.4.1, 2.4.1, 1.4.2"). Dedupe and sort for
                # readable output while keeping the underlying ordering
                # information available via the example_titles list.
                raw_sections = c.get("sections", []) or []
                sections = sorted({s for s in raw_sections if s})
                examples = c.get("example_titles", []) or []
                guidance = c.get("suggested_guidance", "(no guidance text generated)")

                lines.append(f"### {count}×: {label}")
                lines.append("")
                if sections:
                    lines.append(f"**ASVS sections:** {', '.join(sections)}")
                    lines.append("")
                if examples:
                    lines.append("**Example finding titles:**")
                    for ex in examples[:5]:
                        lines.append(f"- {ex}")
                    lines.append("")
                lines.append("**Suggested AGENTS.md / SECURITY.md addition:**")
                lines.append("")
                lines.append("```markdown")
                lines.append(guidance)
                lines.append("```")
                lines.append("")
                lines.append(
                    "Upload with `asvs_guidance_upload` (repo, filename, "
                    "fileContents), then pass "
                    "`supplementalData: audit_guidance:<repo>` to the orchestrator "
                    "on the next run so the audit phase reads this guidance "
                    "alongside source code."
                )
                lines.append("")
            lines.extend(_codified_section_lines())
            return "\n".join(lines)

        def _build_review_queue_md(entries, profile_hash):
            review = [e for e in entries if e.get("confidence", "").lower() in ("medium", "low")]
            lines = [
                "# Relevance Filter — Human Review Queue",
                "",
                f"**Profile hash:** `{profile_hash}`",
                f"**Items needing review:** {len(review)}",
                "",
                "*These drops had medium or low confidence. The filter dropped them, but "
                "the project profile did not explicitly authorize the drop — it was an "
                "inference. Review to confirm the drop is correct; if not, add explicit "
                "guidance so the next run is high-confidence.*",
                "",
            ]
            if not review:
                lines.append("*All drops were high-confidence; nothing to review.*")
                return "\n".join(lines)

            for conf_level in ("low", "medium"):
                items = [e for e in review if e.get("confidence", "").lower() == conf_level]
                if not items:
                    continue
                lines.append(f"## {conf_level.title()}-confidence drops ({len(items)})")
                lines.append("")
                for e in items:
                    lines.append(
                        f"- **{e['section']}** {e['finding_id']} "
                        f"({e['severity']}): {e['title']}"
                    )
                    lines.append(f"  - **Drop reason:** {e['reason']}")
                    lines.append("")
            return "\n".join(lines)

        # ═══════════════════════════════════════════════════════════════
        # PHASE 1 — Project Security Profile
        # ═══════════════════════════════════════════════════════════════
        print("\n[filter] === Phase 1: Project Security Profile ===")

        # ── Use the pre-built profile from Step 1.5 if available ──
        # The asvs_security_profile agent synthesizes the profile early and
        # stores it in security_profile:{repo}. Read it here and SKIP the
        # build below. Absent/empty -> build it ourselves (fallback).
        #
        # Initialize build-only vars to safe defaults FIRST. On the pre-built
        # path the build block is skipped, so vars it would populate
        # (policy_docs, github_root_hits) must still exist for the later Phase 3
        # reporting and summary lines that reference them. Empty/zero is
        # accurate here: this run did not gather docs itself, the profile agent
        # did. The build path overwrites these.
        policy_docs = {}
        github_root_hits = 0
        _prebuilt_profile = None
        profile_hash = None
        if security_profile_ns_in:
            try:
                _sp_ns = data_store.use_namespace(security_profile_ns_in)
                _pp = _sp_ns.get('profile.md')
                if _pp and isinstance(_pp, str) and len(_pp) > 100:
                    _prebuilt_profile = _pp
                    try:
                        _meta = _sp_ns.get('profile.meta.json')
                        if _meta:
                            import json as _json
                            profile_hash = (_json.loads(_meta) or {}).get('profile_hash')
                    except Exception:
                        profile_hash = None
                    profile = _prebuilt_profile
                    print(f'[filter] using pre-built security profile from {security_profile_ns_in} (hash={profile_hash})')
                else:
                    print('[filter] security_profile namespace present but empty; building profile locally (fallback)')
            except Exception as _e:
                print(f'[filter] could not read pre-built profile ({_e}); building locally (fallback)')

        if _prebuilt_profile is None:
            SOURCE_DOC_PATTERNS = [
                # canonical project policy docs at root or any depth — extensions
                # required so `*/security/permissions.py` doesn't match
                "security.md", "security.rst", "security.txt", "security",
                "*/security.md", "*/security.rst", "*/security.txt", "*/security",
                "agents.md", "agents.rst",
                "*/agents.md", "*/agents.rst",
                "threatmodel.md", "threatmodel.rst", "threat_model.md", "threat_model.rst",
                "threat-model.md", "threat-model.rst",
                "threat-modeling.md", "threat-modeling.rst",
                "*/threatmodel.md", "*/threatmodel.rst",
                "*/threat_model.md", "*/threat_model.rst",
                "*/threat-model.md", "*/threat-model.rst",
                "*/threat-modeling.md", "*/threat-modeling.rst",
                # security-policy named variants
                "security-policy.md", "security-policy.rst",
                "*/security-policy.md", "*/security-policy.rst",
                # RFC 9116 well-known security contact/policy file
                "security.txt", ".well-known/security.txt",
                "*/.well-known/security.txt",
                # docs/security tree — extensions required to skip
                # __init__.py, helpers, etc. that happen to live alongside
                "docs/security/*.md", "docs/security/*.rst",
                "docs/security/**/*.md", "docs/security/**/*.rst",
                "*/docs/security/*.md", "*/docs/security/*.rst",
                "*/docs/security/**/*.md", "*/docs/security/**/*.rst",
                # project-convention "X.security.md" sidecars
                "*.security.md", "*/*.security.md",
                # other security-themed prose docs (extension-bound)
                "docs/*security*.rst", "docs/*security*.md",
                "*/docs/*security*.rst", "*/docs/*security*.md",

                # --- AsciiDoc (.adoc) -------------------------------------
                # ASF projects (and many others) write documentation in
                # AsciiDoc, usually in an Antora layout:
                #   docs/<component>/modules/ROOT/pages/<name>.adoc
                # Camel's canonical threat model lives at
                #   docs/user-manual/modules/ROOT/pages/security-model.adoc
                # which matched NOTHING above -- every pattern was .md/.rst/.txt
                # -- so the profile was built from AGENTS.md alone and the
                # canonical document was silently absent. The profile itself
                # reported it "was not provided as a source document".
                "security.adoc", "*/security.adoc",
                "agents.adoc", "*/agents.adoc",
                "security-model.adoc", "*/security-model.adoc",
                "security_model.adoc", "*/security_model.adoc",
                "threatmodel.adoc", "*/threatmodel.adoc",
                "threat_model.adoc", "*/threat_model.adoc",
                "threat-model.adoc", "*/threat-model.adoc",
                "threat-modeling.adoc", "*/threat-modeling.adoc",
                "security-policy.adoc", "*/security-policy.adoc",
                "docs/security/*.adoc", "docs/security/**/*.adoc",
                "*/docs/security/*.adoc", "*/docs/security/**/*.adoc",
                "docs/*security*.adoc", "*/docs/*security*.adoc",
                "*.security.adoc", "*/*.security.adoc",
                # Antora page trees: catch security-themed pages at any depth
                # under a modules/*/pages/ directory.
                "**/pages/*security*.adoc", "**/pages/*threat*.adoc",
                "**/modules/**/pages/*security*.adoc",
                "**/modules/**/pages/*threat*.adoc",
            ]

            # Hard exclude: even if a pattern matches, drop files with these
            # extensions. Belt-and-suspenders against any future pattern that
            # could pick up code/test files.
            EXCLUDED_DOC_EXTENSIONS = (
                ".py", ".pyc", ".pyi",
                ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
                ".go", ".rs", ".java", ".kt", ".scala",
                ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
                ".rb", ".php", ".swift", ".cs",
                ".yaml", ".yml", ".toml", ".ini", ".cfg",
                ".lock", ".json",
            )

            # repo-root paths to attempt via GitHub Contents API
            REPO_ROOT_PATHS = [
                "SECURITY.md", "SECURITY.rst", "SECURITY",
                "AGENTS.md", "AGENTS.rst",
                "THREATMODEL.md", "THREAT_MODEL.md",
                ".github/SECURITY.md",
                "docs/SECURITY.md",
            ]

            try:
                # Bulk-load the whole source namespace so the candidate loop
                # below can do dict lookups instead of per-key get() calls.
                # On a typical Mahout-sized repo this was ~100-500 candidate
                # docs each fetched separately; get_all() makes it one call.
                source_all = source_ns.get_all() or {}
                source_keys = list(source_all.keys())
            except Exception as e:
                print(f"[filter] WARN: could not list source namespace: {e}")
                source_all = {}
                source_keys = []

            candidate_keys = []
            for key in source_keys:
                kl = key.lower()
                # Hard exclude code/test files even if a glob matches their path
                if kl.endswith(EXCLUDED_DOC_EXTENSIONS):
                    continue
                for pattern in SOURCE_DOC_PATTERNS:
                    if fnmatch.fnmatch(kl, pattern.lower()):
                        candidate_keys.append(key)
                        break
            candidate_keys = sorted(set(candidate_keys))
            print(f"[filter] discovered {len(candidate_keys)} candidate docs in source namespace")

            # Project documentation that isn't named for security but states how
            # security works (weblib's docs/sessions.md, docs/oauth.md,
            # docs/app-secret.md, docs/limits.md): a doc in a docs/ directory, or the
            # root README, counts when it covers at least four distinct security
            # topics. It ranks by _doc_priority like the rest (tier 3 when the path
            # says auth or secret, otherwise 4), so docs named for security still win
            # the budget. Without this a repo whose security documentation is spread
            # over ordinary docs got an empty profile and a filter with no authority.
            _PROJECT_DOC_GLOBS = ("docs/*.md", "docs/*.rst", "docs/*.adoc", "doc/*.md", "doc/*.rst",
                                  "*/docs/*.md", "*/docs/*.rst", "*/docs/*.adoc",
                                  "readme.md", "readme.rst", "readme.adoc")
            _SKIP_NAMES = ("changelog", "changes", "history", "license", "notice", "contributing",
                           "code_of_conduct", "code-of-conduct", "release", "authors")
            _SEC_TERMS = ("authenticat", "authoriz", "session", "secret", "password", "token",
                          "csrf", "oauth", "tls", "cookie", "permission", "vulnerab", "injection",
                          "escap", "rate limit", "credential", "encrypt", "redirect", "validat")
            _project_docs = []
            for _k in source_keys:
                _kl = _k.lower()
                if _k in candidate_keys or _kl.endswith(EXCLUDED_DOC_EXTENSIONS):
                    continue
                if _kl.rsplit("/", 1)[-1].startswith(_SKIP_NAMES):
                    continue
                if not any(fnmatch.fnmatch(_kl, _g) for _g in _PROJECT_DOC_GLOBS):
                    continue
                _raw = source_all.get(_k)
                _txt = _raw if isinstance(_raw, str) else (json.dumps(_raw) if _raw is not None else "")
                _low = _txt.lower()
                if sum(1 for _t in _SEC_TERMS if _t in _low) >= 4:
                    _project_docs.append(_k)
            if _project_docs:
                candidate_keys = sorted(set(candidate_keys) | set(_project_docs))
                print(f"[filter] + {len(_project_docs)} project doc(s) describing security behaviour: "
                      f"{', '.join(sorted(_project_docs)[:12])}"
                      + (" ..." if len(_project_docs) > 12 else ""))

            # ─── priority + budget for the doc set ─────────────────────────
            # Collect candidates from ALL three sources (source namespace,
            # repo-root GitHub fetch, explicit guidance namespaces) before
            # applying the budget. Earlier version sorted within each source
            # in order, which caused tier-2/3 source-namespace docs to fill
            # the budget before tier-1 repo-root docs like AGENTS.md and
            # SECURITY.md were even considered. Now: global sort, top tiers
            # win regardless of where they came from.

            PER_DOC_CHAR_CAP = 30000
            TOTAL_CHAR_BUDGET = 120000

            def _doc_priority(key):
                """Lower number = higher priority. Drives global ordering when
                the total budget can't fit all candidates."""
                basename = key.rsplit("/", 1)[-1].lower()
                full = key.lower()
                # Tier 1 — canonical top-level project policy docs
                if basename in (
                    "agents.md", "agents.rst",
                    "security.md", "security.rst", "security",
                    "security.txt", "security-policy.md", "security-policy.rst",
                    "threatmodel.md", "threat_model.md", "threat-model.md",
                    "threat-modeling.md",
                ):
                    return 1
                # Tier 2 — documented security/threat models
                if ("security_model" in full or "threatmodel" in full
                        or "threat_model" in full or "threat-model" in full):
                    return 2
                # Tier 3 — sensitive-data / authn / authz / policies
                if any(t in full for t in (
                    "secret", "auth", "permission", "audit_log", "fernet",
                    "vulnerabilit", "releasing_security", "sbom",
                )):
                    return 3
                # Tier 4 — everything else under docs/security
                return 4

            # Collect from all sources into one ranked list before applying budget
            all_candidates = []  # list of (priority, label, key, content)

            # Source namespace
            for key in candidate_keys:
                # Use the pre-loaded source_all dict instead of a fresh
                # CouchDB get() per candidate. _read_ns_value's shape
                # normalization (handle dict-wrapped values) inlined here.
                raw = source_all.get(key)
                if raw is None:
                    continue
                if isinstance(raw, dict):
                    content = raw.get("report") or raw.get("content") or raw.get("body") or json.dumps(raw)
                else:
                    content = raw if isinstance(raw, str) else str(raw)
                if not content or len(content) < 200:
                    continue
                all_candidates.append(
                    (_doc_priority(key), f"source::{key}", key, content)
                )

            # repo-root inheritance: pull top-level project docs via GitHub.
            # Skip a remote fetch if the same basename already exists locally
            # in the source namespace (the local copy is in-scope for this audit).
            github_root_hits = 0
            if owner_repo_root:
                already_have_basenames = {
                    k.rsplit("/", 1)[-1].lower()
                    for k in candidate_keys
                }
                for rp in REPO_ROOT_PATHS:
                    rp_basename = rp.rsplit("/", 1)[-1].lower()
                    if rp_basename in already_have_basenames:
                        continue
                    content = await _fetch_github_file(owner_repo_root, rp)
                    if not content or len(content) < 200:
                        continue
                    all_candidates.append(
                        (_doc_priority(rp), f"github://{owner_repo_root}/{rp}", rp, content)
                    )
                    github_root_hits += 1
            print(f"[filter] fetched {github_root_hits} repo-root docs from GitHub")

            # Explicitly-supplied canonical security/threat-model document.
            # Fetched unconditionally and given the highest priority: if an
            # operator names a document, it is the authority, and it must not
            # depend on whether some filename pattern happens to match it.
            # Accepts a GitHub blob URL (converted to raw), a raw URL, or a
            # bare in-repo path.
            if security_model_url:
                _sm_url = security_model_url.strip()
                _sm_name = _sm_url.rsplit("/", 1)[-1] or "security-model"
                _sm_content = None

                if not _sm_url.lower().startswith(("http://", "https://")):
                    # Bare in-repo path: prefer the local namespace copy, else
                    # fetch it from GitHub.
                    _sm_path = _sm_url.lstrip("/")
                    _sm_content = source_all.get(_sm_path)
                    if not _sm_content and owner_repo_root:
                        _sm_content = await _fetch_github_file(owner_repo_root, _sm_path)
                    _sm_origin = f"explicit://{_sm_path}"
                else:
                    # github.com/<o>/<r>/blob/<ref>/<path> -> raw.githubusercontent
                    _raw = _sm_url
                    if "github.com" in _raw and "/blob/" in _raw:
                        _raw = (_raw.replace("github.com", "raw.githubusercontent.com")
                                    .replace("/blob/", "/", 1))
                    try:
                        _resp = await http_client.get(_raw, timeout=30.0,
                                                      follow_redirects=True)
                        if _resp.status_code == 200:
                            _sm_content = _resp.text
                        else:
                            print(f"[filter] WARN: security_model_url fetch returned "
                                  f"HTTP {_resp.status_code}: {_raw}")
                    except Exception as e:
                        print(f"[filter] WARN: security_model_url fetch failed: "
                              f"{type(e).__name__}: {e}")
                    _sm_origin = _raw

                if _sm_content and len(_sm_content) >= 200:
                    # Priority 0 = above every discovered doc.
                    all_candidates.append((0, _sm_origin, _sm_name, _sm_content))
                    print(f"[filter] security_model_url: loaded {_sm_name} "
                          f"({len(_sm_content)} chars) as tier-0 authority")
                else:
                    # Loud, because the profile would otherwise be built without
                    # the document the operator explicitly designated -- exactly
                    # the silent failure this parameter exists to prevent.
                    print(f"[filter] WARNING: security_model_url was supplied but "
                          f"could not be loaded ({_sm_url}). The profile will be "
                          f"built WITHOUT the designated canonical document.")

            # Explicit guidance namespaces — tier-1 (user-curated authority)
            for gns_name in guidance_namespaces:
                try:
                    # One get_all() per guidance namespace rather than
                    # list_keys + per-key get. Guidance namespaces are
                    # typically small (a handful of docs) so memory is
                    # fine; the savings is N+1 -> 1 HTTP calls per
                    # namespace.
                    gns = data_store.use_namespace(gns_name)
                    gdata = gns.get_all() or {}
                    for gkey, raw in gdata.items():
                        if raw is None:
                            continue
                        if isinstance(raw, dict):
                            content = raw.get("report") or raw.get("content") or raw.get("body") or json.dumps(raw)
                        else:
                            content = raw if isinstance(raw, str) else str(raw)
                        if not content:
                            continue
                        all_candidates.append((1, f"{gns_name}::{gkey}", gkey, content))
                except Exception as e:
                    print(f"[filter] WARN: guidance namespace {gns_name}: {e}")

            # ----------------------------------------------------------------
            # Link-following (one hop): a policy doc often POINTS to the real
            # threat model rather than containing it, e.g. SECURITY.md saying
            # "for the threat model, trust boundaries, and design decisions see
            # docs/reference/security.md". Filename-based discovery + basename
            # priority only catch such a target by luck (if it happens to be
            # named like a canonical policy doc). Here we honor the explicit
            # human signal: extract relative links from each discovered policy
            # doc to other in-repo .md/.rst files, fetch them, and add them at
            # the SAME priority tier as the doc that linked them. A doc that
            # SECURITY.md (tier 1) designates as the threat model thus inherits
            # tier 1 — by designation, not by filename.
            #
            # Bounded and fail-soft: one hop only, repo-local doc files only,
            # capped total, dedup against what we already have, skip anchors and
            # external URLs. Never raises into the pipeline.
            try:
                LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
                DOC_EXTS = (".md", ".rst", ".txt")
                MAX_FOLLOWED = 12          # cap new docs pulled in via links
                followed_count = 0
                # basenames/keys we already hold, to avoid re-adding
                have_keys = {c[2].lower() for c in all_candidates}
                have_basenames = {c[2].rsplit("/", 1)[-1].lower() for c in all_candidates}

                def _resolve_rel(base_key, link):
                    # Resolve a relative link against the linking doc's directory.
                    # Strip anchors/query, reject absolute URLs and mailto.
                    link = link.strip().split("#", 1)[0].split("?", 1)[0].strip()
                    if not link:
                        return None
                    low = link.lower()
                    if low.startswith(("http://", "https://", "mailto:", "//", "ftp:")):
                        return None
                    if not low.endswith(DOC_EXTS):
                        return None
                    base_dir = base_key.rsplit("/", 1)[0] if "/" in base_key else ""
                    if link.startswith("/"):
                        # repo-absolute
                        parts = link.lstrip("/").split("/")
                    else:
                        parts = (base_dir.split("/") if base_dir else []) + link.split("/")
                    # normalize . and ..
                    stack = []
                    for p in parts:
                        if p in ("", "."):
                            continue
                        if p == "..":
                            if stack:
                                stack.pop()
                            continue
                        stack.append(p)
                    return "/".join(stack) if stack else None

                # Snapshot the discovered docs to walk (don't mutate while iterating).
                seed_docs = list(all_candidates)
                for prio, label, key, content in seed_docs:
                    if followed_count >= MAX_FOLLOWED:
                        break
                    # Only follow from genuine policy docs, not from arbitrary
                    # tier-4 matches, to keep the hop meaningful. Tiers 1-3.
                    if prio > 3:
                        continue
                    for m in LINK_RE.finditer(content or ""):
                        if followed_count >= MAX_FOLLOWED:
                            break
                        target = _resolve_rel(key, m.group(1))
                        if not target:
                            continue
                        tkey = target.lower()
                        tbase = target.rsplit("/", 1)[-1].lower()
                        if tkey in have_keys or tbase in have_basenames:
                            continue
                        # Try the local source namespace first (already downloaded),
                        # then fall back to GitHub for repo-root-relative docs.
                        tcontent = None
                        raw = source_all.get(target)
                        if raw is None:
                            # case-insensitive local lookup
                            for sk, sv in source_all.items():
                                if sk.lower() == tkey:
                                    raw = sv
                                    break
                        if raw is not None:
                            if isinstance(raw, dict):
                                tcontent = (raw.get("report") or raw.get("content")
                                            or raw.get("body") or json.dumps(raw))
                            else:
                                tcontent = raw if isinstance(raw, str) else str(raw)
                        if not tcontent and owner_repo_root:
                            tcontent = await _fetch_github_file(owner_repo_root, target)
                        if not tcontent or len(tcontent) < 200:
                            continue
                        # Inherit the LINKING doc's priority — the designation
                        # ("see X for the threat model") is the authority signal.
                        all_candidates.append(
                            (prio, f"linked-from[{key}]::{target}", target, tcontent))
                        have_keys.add(tkey)
                        have_basenames.add(tbase)
                        followed_count += 1
                        print(f"[filter] followed link {key} -> {target} "
                              f"(inherited priority {prio})")
                if followed_count:
                    print(f"[filter] link-following added {followed_count} doc(s)")
            except Exception as e:
                print(f"[filter] WARN: link-following skipped: {type(e).__name__}: {e}")

            # Sort by priority globally; within a tier, prefer shorter docs
            # (more likely to be canonical/concise) and stable filename order
            all_candidates.sort(key=lambda c: (c[0], len(c[3]), c[2].lower()))

            policy_docs = {}
            included_summary = []  # (priority, label, key, chars)
            skipped_for_budget = []
            total_chars = 0

            for priority, label, key, content in all_candidates:
                capped = content[:PER_DOC_CHAR_CAP]
                if total_chars + len(capped) > TOTAL_CHAR_BUDGET:
                    skipped_for_budget.append((priority, label, key, len(capped)))
                    continue
                policy_docs[label] = capped
                included_summary.append((priority, label, key, len(capped)))
                total_chars += len(capped)

            print(f"[filter] policy docs assembled: {len(policy_docs)} files, "
                  f"{total_chars} chars ({total_chars * 100 // TOTAL_CHAR_BUDGET}% of budget)")
            if included_summary:
                print(f"[filter] included docs by tier:")
                for p, _lbl, k, sz in sorted(included_summary)[:30]:
                    print(f"  + tier {p}, {sz} chars: {k}")
            if skipped_for_budget:
                print(f"[filter] skipped {len(skipped_for_budget)} over-budget docs:")
                for p, _lbl, k, sz in skipped_for_budget[:10]:
                    print(f"  - tier {p}, {sz} chars: {k}")

            if not policy_docs:
                print("[filter] no policy docs found — profile empty, filter pass-through")
                profile = (
                    "# Project Security Profile\n\n"
                    "*No security-policy documents discovered. Relevance filter has no "
                    "project-specific authority and treats all findings as in-scope.*\n"
                )
                profile_hash = "empty"
            else:
                docs_blob = json.dumps(policy_docs, sort_keys=True)
                profile_hash = hashlib.sha256(docs_blob.encode("utf-8")).hexdigest()[:16]
                profile_cache_key = f"profile:{profile_hash}"

                cached_profile = None
                try:
                    cached_profile = cache_ns.get(profile_cache_key)
                except Exception:
                    cached_profile = None

                if cached_profile and isinstance(cached_profile, str) and len(cached_profile) > 100:
                    print(f"[filter] profile cache hit ({profile_hash})")
                    profile = cached_profile
                else:
                    PROFILE_PROMPT = (
                        "You are reading a project's own security-policy documents, threat model "
                        "writeups, contributor guides, and architecture notes.\n\n"
                        "Produce a structured 'Project Security Profile' that captures THIS "
                        "project's stated security stance — what it considers a vulnerability, "
                        "what it explicitly delegates (to deployment manager, reverse proxy, IdP, "
                        "etc.), what components are documented as dev-only, what trade-offs are "
                        "documented as intentional, and any documented severity / remediation "
                        "policies.\n\n"
                        "This profile will be used by an audit-triage step that decides which "
                        "security findings to keep, drop, or reclassify. Be precise — quote "
                        "document references verbatim where possible. Do NOT invent or extrapolate; "
                        "only include things the docs actually state.\n\n"
                        "Output EXACTLY this structure:\n\n"
                        "# Project Security Profile\n\n"
                        "## Trust Boundaries\n"
                        "Who/what the project considers trusted vs. untrusted.\n\n"
                        "## Explicitly Delegated Controls\n"
                        "Things the project documents as NOT its responsibility.\n"
                        "Format: - **<control>**: delegated to <party>. Source: <doc>:<section>\n\n"
                        "## Dev-Only Components\n"
                        "Code paths documented as for development/testing only.\n"
                        "Format: - **<component>** at <path>: <reason>. Source: <doc>\n\n"
                        "## Documented Design Decisions\n"
                        "Intentional security trade-offs.\n"
                        "Format: - **<decision>**: <rationale>. Source: <doc>\n\n"
                        "## Documented Policies (commonly mis-flagged as missing)\n"
                        "Format: - **<policy>** documented in <doc>: <one-line summary>\n\n"
                        "## Out-of-Scope ASVS Categories\n"
                        "Categories not applicable to this project's architecture.\n"
                        "Format: - **ASVS <chapter>**: <reason>\n\n"
                        "## Severity / Remediation Policy (if documented)\n"
                        "If the project documents its own severity scale or remediation timeframes, "
                        "summarize. Otherwise omit this section.\n\n"
                        "---\n\nSource documents:\n\n"
                    )

                    async def _attempt_synthesis(docs_subset, attempt_label):
                        docs_section = "\n\n---\n\n".join(
                            f"### Document: {path}\n\n{content}"
                            for path, content in docs_subset.items()
                        )
                        prompt_chars = len(PROFILE_PROMPT) + len(docs_section)
                        print(f"[filter] synthesis {attempt_label}: "
                              f"{len(docs_subset)} docs, {prompt_chars} chars total")
                        result, _ = await call_llm(
                            provider=PROFILE["provider"],
                            model=PROFILE["model"],
                            messages=[{"role": "user", "content": PROFILE_PROMPT + docs_section}],
                            parameters=PROFILE["params"],
                            timeout=PROFILE["timeout"], **_stream_kw(PROFILE))
                        return result

                    profile = None
                    last_error = None
                    last_traceback = ""
                    attempts_tried = []
                    # First attempt: all included docs
                    try:
                        profile = await _attempt_synthesis(policy_docs, "attempt 1 (full)")
                        attempts_tried.append(("attempt 1 (full)", len(policy_docs), "ok"))
                    except Exception as e:
                        import traceback as _tb
                        last_error = e
                        last_traceback = _tb.format_exc()
                        attempts_tried.append((
                            "attempt 1 (full)", len(policy_docs),
                            f"{type(e).__name__}: {str(e) or '(no message)'}",
                        ))
                        print(f"[filter] attempt 1 FAILED: {type(e).__name__}: {e}")
                        print(last_traceback)

                    # Retry with priority-1 + priority-2 docs only, in case the
                    # first attempt failed due to input size.
                    if not profile or len(profile) < 100:
                        reduced = {
                            label: content
                            for label, content in policy_docs.items()
                            if any(
                                (pri, key) for pri, _lbl, key, _ in included_summary
                                if pri <= 2 and label.endswith(key)
                            )
                        }
                        # Fallback heuristic: if filter above produced nothing
                        # (label matching missed), keep the smallest half by char count
                        if not reduced:
                            items = sorted(policy_docs.items(), key=lambda kv: len(kv[1]))
                            keep = max(1, len(items) // 2)
                            reduced = dict(items[:keep])
                        if reduced and reduced != policy_docs:
                            try:
                                profile = await _attempt_synthesis(
                                    reduced,
                                    f"attempt 2 (reduced to {len(reduced)} priority docs)",
                                )
                                attempts_tried.append((
                                    "attempt 2 (reduced)", len(reduced), "ok",
                                ))
                                last_error = None  # success on retry
                            except Exception as e:
                                import traceback as _tb
                                last_error = e
                                last_traceback = _tb.format_exc()
                                attempts_tried.append((
                                    f"attempt 2 (reduced to {len(reduced)})",
                                    len(reduced),
                                    f"{type(e).__name__}: {str(e) or '(no message)'}",
                                ))
                                print(f"[filter] attempt 2 FAILED: {type(e).__name__}: {e}")

                    if profile and len(profile) > 100:
                        # ── Surface SECURITY-PROFILING provenance (only) ──
                        # Documents where the SECURITY PROFILE came from -- the
                        # project's own policy/threat-model docs + any explicit
                        # securityModelUrl. Does NOT include audit-guidance docs:
                        # guidance is a separate category, reported separately.
                        def _is_guidance(label):
                            return "::" in label and label.split("::", 1)[0].startswith("audit_guidance:")
                        def _src_kind(label, prio):
                            if label.startswith("explicit://") or label.startswith("linked-from"):
                                return "explicit security model (securityModelUrl)"
                            if prio == 0:
                                return "explicit security model"
                            return "repo-discovered policy doc"
                        _profiling = [
                            (p, lbl, k, sz) for (p, lbl, k, sz) in included_summary
                            if not _is_guidance(lbl)
                        ]
                        _guidance = [
                            (p, lbl, k, sz) for (p, lbl, k, sz) in included_summary
                            if _is_guidance(lbl)
                        ]
                        _prof_lines = "\n".join(
                            f"- **{_src_kind(lbl, p)}**, tier {p}, {sz:,} chars: `{k}`"
                            for p, lbl, k, sz in sorted(_profiling)
                        ) or "_(no security-policy documents found — profile has no project-specific authority)_"
                        _prof_skipped = "\n".join(
                            f"- tier {p}, {sz:,} chars: `{k}`"
                            for p, lbl, k, sz in sorted(skipped_for_budget)
                            if not _is_guidance(lbl)
                        )
                        _sources_section = (
                            "## Security Profiling — Sources\n\n"
                            f"This profile was synthesized from **{len(_profiling)} "
                            f"security-policy document(s)**. Profile hash: "
                            f"`{profile_hash}`. (Audit guidance is a separate input "
                            f"and is not part of the security authority.)\n\n"
                            "Security-profiling documents, in priority order "
                            "(explicit security model = highest authority, then "
                            "repo-discovered policy docs):\n\n"
                            f"{_prof_lines}\n\n"
                        )
                        if _prof_skipped:
                            _sources_section += (
                                "Security-policy documents found but excluded for "
                                f"size budget:\n\n{_prof_skipped}\n\n"
                            )
                        if _guidance:
                            _g = "\n".join(f"- `{k}`" for p, lbl, k, sz in sorted(_guidance))
                            _sources_section += (
                                "Audit-guidance documents also consulted during "
                                "triage (separate category, not security authority):"
                                f"\n\n{_g}\n\n"
                            )
                        _sources_section += "---\n\n"
                        if profile.startswith("# Project Security Profile"):
                            _nl = profile.find("\n\n")
                            if _nl != -1:
                                profile = (profile[:_nl + 2] + _sources_section + profile[_nl + 2:])
                            else:
                                profile = profile + "\n\n" + _sources_section
                        else:
                            profile = _sources_section + profile
                        try:
                            cache_ns.set(profile_cache_key, profile)
                        except Exception as e:
                            print(f"[filter] WARN: profile cache write failed: {e}")
                        print(f"[filter] profile synthesized ({len(profile)} chars)")
                    elif last_error is not None:
                        # All attempts raised. Write a self-describing failure
                        # profile so the artifact tells us what happened without
                        # needing access to orchestrator logs.
                        err_type = type(last_error).__name__
                        err_msg = (str(last_error) or "(no message)")[:800]
                        attempt_lines = "\n".join(
                            f"- {label}: {n_docs} docs → {status}"
                            for label, n_docs, status in attempts_tried
                        )
                        included_lines = "\n".join(
                            f"- tier {p}, {sz} chars: `{k}`"
                            for p, _lbl, k, sz in sorted(included_summary)[:30]
                        )
                        skipped_lines = "\n".join(
                            f"- tier {p}, {sz} chars: `{k}`"
                            for p, _lbl, k, sz in skipped_for_budget[:30]
                        ) or "_(none)_"
                        profile = (
                            f"# Project Security Profile\n\n"
                            f"*Profile generation failed across all retry attempts. The relevance "
                            f"filter is operating without project-specific authority for this run, "
                            f"so no findings were dropped.*\n\n"
                            f"## Failure details\n\n"
                            f"- **Error type:** `{err_type}`\n"
                            f"- **Error message:** `{err_msg}`\n"
                            f"- **Profile hash:** `{profile_hash}`\n"
                            f"- **Total chars across attempted docs:** {total_chars} "
                            f"(budget {TOTAL_CHAR_BUDGET})\n\n"
                            f"## Attempts\n\n{attempt_lines}\n\n"
                            f"## Docs included in attempt 1\n\n{included_lines}\n\n"
                            f"## Docs skipped for budget\n\n{skipped_lines}\n\n"
                            f"## Last traceback\n\n```\n{last_traceback[:3000]}\n```\n"
                        )
                    else:
                        profile = (
                            f"# Project Security Profile\n\n"
                            f"*Profile synthesis returned empty content.*\n\n"
                            f"- Profile hash: `{profile_hash}`\n"
                            f"- Docs sent: {len(policy_docs)}\n"
                            f"- Total chars: {total_chars}\n"
                        )

        # ═══════════════════════════════════════════════════════════════
        # PHASE 2 — Per-chapter triage with confidence scoring
        # ═══════════════════════════════════════════════════════════════
        print("\n[filter] === Phase 2: Per-chapter triage ===")

        try:
            # Bulk-load the whole reports namespace so the pass-through
            # path further down can do dict lookups instead of per-key
            # gets. The audit can produce hundreds of per-section
            # reports under multiple passes; this collapses
            # potentially-hundreds of CouchDB reads into one.
            reports_all = reports_ns.get_all() or {}
            all_report_keys = list(reports_all.keys())
        except Exception as e:
            print(f"[filter] ERROR listing reports namespace: {e}")
            reports_all = {}
            all_report_keys = []

        section_keys = [k for k in all_report_keys if re.search(r'(?:^|/)(\d+\.\d+\.\d+)\.md$', k)]
        if only_passes:
            section_keys = [k for k in section_keys if k.split("/", 1)[0] in only_passes]
        print(f"[filter] found {len(section_keys)} per-section reports")

        if not section_keys:
            return {
                "outputText": (
                    "Relevance filter: no per-section reports found in "
                    f"{reports_namespace}; nothing to filter.\n"
                ),
                "filteredReportsNamespace": filtered_ns_name,
            }

        # ---- Does a section report contain any finding? -----------------
        # Shared, line for line, by asvs_relevance_filter and
        # asvs_consolidate (agents cannot import from each other). Most
        # section reports have none, often two in three or more, and
        # each still cost a triage share and an
        # extraction call. A report goes to a model unless this says,
        # conservatively, that there is nothing in it: any finding id,
        # severity heading or severity line, a non-zero overview count, a
        # parse-failed section, or a findings subsection with real text in it
        # all count as findings. ASVS_SKIP_EMPTY_REPORTS=false sends every
        # report to the models as before.
        _SKIP_EMPTY = (os.environ.get("ASVS_SKIP_EMPTY_REPORTS") or "true").strip().lower() not in (
            "0", "false", "no", "off")
        _F_ID_RE = re.compile(
            r'ASVS-\d+-(?:CRIT(?:ICAL)?|HIGH|MED(?:IUM)?|LOW|INFO(?:RMATIONAL)?)-\d+', re.I)
        _F_SEV_HEAD_RE = re.compile(
            r'(?im)^\s{0,3}#{1,6}\s*\[?\s*(?:critical|high|medium|low|info|informational)\s*'
            r'(?:\]|$|\s*[:–—]|\s+-\s)')
        _F_SEV_LINE_RE = re.compile(
            r'(?im)(?:\*\*\s*severity\s*:?\s*\*\*\s*:?|^\s*[-*]?\s*severity\s*[:|]|'
            r'\|\s*\**\s*severity\s*\**\s*\|)\s*\**\s*\[?\s*(?:critical|high|medium|low|info)')
        _F_SEV_BOLD_RE = re.compile(r'\*\*\s*\[?(?:CRITICAL|HIGH|MEDIUM|LOW)\]?\s*\*\*')
        _F_OVERVIEW_RE = re.compile(
            r'(?im)^\|\s*[^|\n]*?\b(?:critical|high|medium|low|info)\b\s*\|\s*(\d+)\s*\|')
        _F_NONE_RE = re.compile(
            r'no (?:security )?findings|no (?:issues|vulnerabilities|defects) (?:were )?'
            r'(?:found|identified|detected)|nothing to report|not applicable|n/a', re.I)

        def _report_has_findings(text):
            if not text:
                return False
            t = text if isinstance(text, str) else str(text)
            if "SECTION PARSE FAILED" in t:
                return True
            if (_F_ID_RE.search(t) or _F_SEV_HEAD_RE.search(t) or _F_SEV_LINE_RE.search(t)
                    or _F_SEV_BOLD_RE.search(t)):
                return True
            if any(int(m.group(1)) > 0 for m in _F_OVERVIEW_RE.finditer(t)):
                return True
            for m in re.finditer(r'(?im)^\s{0,3}#{2,5}\s*(?:\*\*)?\s*findings\b[^\n]*$', t):
                nxt = re.search(r'(?im)^\s{0,3}#{2,5}\s*(?:\*\*)?\s*'
                                r'(?:security controls inventory|positive patterns|asvs[-\s]|'
                                r'cross-cutting)', t[m.end():])
                sub = t[m.end(): m.end() + nxt.start()] if nxt else t[m.end():]
                flat = " ".join(sub.split())
                if len(flat) > 400 and not _F_NONE_RE.search(flat[:400]):
                    return True
            return False

        # Reports without findings have nothing to triage: they pass through
        # as written (the pass-through below), and consolidation reads their
        # verdict from them directly. Only reports with findings are batched.
        _no_findings = []
        if _SKIP_EMPTY:
            for key in section_keys:
                _v = reports_all.get(key)
                if isinstance(_v, dict):
                    _v = _v.get("report") or _v.get("content") or _v.get("body") or ""
                if not _report_has_findings(_v):
                    _no_findings.append(key)
            if _no_findings:
                print(f"[filter] {len(_no_findings)} of {len(section_keys)} report(s) have no "
                      f"findings: passed through without triage "
                      f"({len(section_keys) - len(_no_findings)} to triage)", flush=True)
        _no_findings_set = set(_no_findings)

        # DECISIONS ONLY, FOR REPORTS IN THE CANONICAL RENDERING. Triage used
        # to return every kept finding in full, so its answer restated the
        # findings it was shown: that is why some batches were cut off
        # at the 16,000-token limit. A report rendered by the bundle from a
        # JSON answer (ASVS_HEAVY_OUTPUT=json, marked <!-- asvs-json v1 -->)
        # has findings code can read back exactly, so for those reports
        # triage answers with ids, severities and drop reasons only, and the
        # kept findings are rebuilt here from the report. A finding the answer
        # neither keeps nor drops is kept: silence never loses a finding.
        # Reports in any other shape are triaged as before.
        # ASVS_FILTER_DECISIONS=false triages every report the old way.
        _decisions_on = (os.environ.get("ASVS_FILTER_DECISIONS") or "true").strip().lower() not in (
            "0", "false", "no", "off")

        def _canonical_findings(text):
            """Findings of a canonical report, or None if it is not one."""
            t = text if isinstance(text, str) else ""
            if "<!-- asvs-json v1 -->" not in t:
                return None
            sm = re.search(r"(\d+\.\d+\.\d+)", t)
            out = []
            heads = list(re.finditer(r"(?m)^####\s*\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]\s*(.+?)\s*$", t))
            for i, h in enumerate(heads):
                end = len(t)
                nxt = re.search(r"(?m)^(?:####\s*\[|###\s|##\s|<!--)", t[h.end():])
                if nxt:
                    end = h.end() + nxt.start()
                body = t[h.end():end]
                fid = re.search(r"\*\*Finding ID:\*\*\s*(\S+)", body)
                if not fid:
                    return None          # not the shape we rendered: triage it the old way
                cwe = re.search(r"\*\*CWE:\*\*\s*(CWE-\d+)", body)
                loc = re.search(r"(?m)^\*\*Location:\*\*\s*(\S+?)(?::(\d+))?(?:\s|$)", body)
                rem = re.search(r"(?s)\*\*Remediation:\*\*\s*(.*)$", body)
                desc = body
                desc = re.sub(r"(?m)^\*\*(?:Finding ID|Severity|CWE|Location):\*\*.*$\n?", "", desc)
                if rem:
                    desc = desc[:desc.find("**Remediation:**")] if "**Remediation:**" in desc else desc
                out.append({
                    "finding_id": fid.group(1).strip(),
                    "title": h.group(2).strip(),
                    "severity": h.group(1).title(),
                    "description": desc.strip(),
                    "recommended_remediation": (rem.group(1).strip() if rem else ""),
                    "asvs_section": sm.group(1) if sm else "",
                    "affected_files": ([{"file": loc.group(1), "line": loc.group(2) or ""}] if loc else []),
                    "cwe": cwe.group(1) if cwe else None,
                })
            return out

        _canon = {}
        if _decisions_on:
            for key in section_keys:
                if key in _no_findings_set:
                    continue
                _v = reports_all.get(key)
                if isinstance(_v, dict):
                    _v = _v.get("report") or _v.get("content") or _v.get("body") or ""
                _cf = _canonical_findings(_v)
                if _cf:
                    _canon[key] = _cf
            if _canon:
                print(f"[filter] {len(_canon)} report(s) in the canonical rendering: "
                      f"triage answers with decisions only for those", flush=True)

        chapter_groups = {}
        for key in section_keys:
            if key in _no_findings_set:
                continue
            m = re.search(r'(\d+)\.\d+\.\d+\.md$', key)
            if not m:
                continue
            chapter = m.group(1)
            chapter_groups.setdefault(chapter, []).append(key)

        batches = []
        _split_groups = []
        for chapter, keys in sorted(chapter_groups.items()):
            _a = [k for k in keys if k in _canon]
            _b = [k for k in keys if k not in _canon]
            for _ks in (_a, _b):
                if _ks:
                    _split_groups.append((chapter, _ks))
        # A report bigger than a batch is triaged in parts, finding by
        # finding, each part under the section's own heading and verdict,
        # and the parts' answers are joined back into one. Sent whole, such
        # a report cannot fit the model: on vllm-project/vllm (2026-12-03)
        # eleven chapter-8 reports of 0.56-1.8 MB each failed against
        # gemma4-26b's window, and their findings went out untriaged.
        _virtual = {}        # part key -> text
        _parts_of = {}       # report key -> its part keys, in order

        def _split_report(text, limit):
            first = re.search(r"(?m)^#{3,4} ", text)
            head = (text[:first.start()] if first else "")[:4000]
            body = text[first.start():] if first else text
            segs = re.split(r"(?m)^(?=#{3,4} )", body) if first else body.split("\n\n")
            room = max(2000, limit - len(head) - 200)
            parts, cur = [], ""
            for sg in segs:
                if len(sg) > room:
                    sg = sg[:room] + "\n\n*(cut here: this finding is longer than one triage batch)*\n"
                if cur and len(cur) + len(sg) > room:
                    parts.append(cur)
                    cur = ""
                cur += sg if first else (sg + "\n\n")
            if cur.strip():
                parts.append(cur)
            return [head + p for p in parts]

        for chapter, keys in _split_groups:
            current = []
            current_size = 0
            for key in sorted(keys):
                content = _read_ns_value(reports_ns, key) or ""
                size = len(content)
                if size > batch_max_chars:
                    _pieces = _split_report(content, batch_max_chars)
                    _n = len(_pieces)
                    for _pi, _piece in enumerate(_pieces, 1):
                        _vk = f"{key}#part{_pi}of{_n}"
                        _virtual[_vk] = _piece
                        _parts_of.setdefault(key, []).append(_vk)
                        if key in _canon:
                            _canon[_vk] = [f for f in _canon[key] if f["finding_id"] in _piece]
                        batches.append((chapter, [_vk]))
                    print(f"[filter] {key}: {size:,} chars, over the batch limit of "
                          f"{batch_max_chars:,}; triaging it in {_n} parts", flush=True)
                    continue
                if current and current_size + size > batch_max_chars:
                    batches.append((chapter, current))
                    current = []
                    current_size = 0
                current.append(key)
                current_size += size
            if current:
                batches.append((chapter, current))

        print(f"[filter] {len(chapter_groups)} chapters → {len(batches)} batches")

        # No profile and no guidance: nothing can authorise a drop, so triage
        # can only rewrite reports to say the same thing. On the 2026-11-07
        # webapp run it spent 30 minutes and 640k MEDIUM prompt
        # tokens on 35 batches to drop 0 of 270 findings, and one batch's
        # malformed answer still had to fall back to pass-through. Every
        # report now passes through as written. ASVS_FILTER_EMPTY_PROFILE=run
        # runs triage anyway.
        if (profile_hash == "empty" and not guidance_namespaces
                and (os.environ.get("ASVS_FILTER_EMPTY_PROFILE") or "").strip().lower() != "run"):
            print(f"[filter] profile is empty and there is no audit guidance: "
                  f"skipping triage; all {len(section_keys)} reports pass through "
                  f"(ASVS_FILTER_EMPTY_PROFILE=run to triage anyway)")
            batches = []

        # Safety net for the defense-in-depth escape hatch. The prompt
        # forbids resurrecting a scope-carved-out finding as a Low
        # "defense-in-depth gap"; this post-pass catches the pattern in
        # case the LLM emits it anyway. Detection requires (a) the
        # description acknowledges a profile carve-out applies AND
        # (b) the description invokes defense-in-depth framing AND
        # (c) the surviving severity is Low or Info. All three together
        # are the escape-hatch shape seen on real runs. Findings matching the pattern are moved from kept
        # to dropped with confidence=medium so they land in the human
        # review queue rather than being silently scrubbed.
        def _is_did_escape_hatch(finding):
            desc = (finding.get("description") or "").lower()
            if not desc:
                return False
            sev = (finding.get("severity") or "").strip().lower()
            if sev not in ("low", "info"):
                return False
            carve_phrases = (
                "trust boundary",
                "out of scope",
                "delegated to",
                "deployment concern",
                "deployment manager",
                "deployer's responsibility",
                "deployer is responsible",
                "administrator-controlled",
                "administrator controlled",
                "configuration-controlled",
                "configuration controlled",
                "dev-only",
                "per profile",
                "per the profile",
                "downgraded from",
                "documented design decision",
                "profile delegates",
            )
            did_phrases = (
                "defense-in-depth",
                "defense in depth",
                "as defense in",
                "as a defense-in-depth",
                "as a defense in depth",
                "defense-in-depth gap",
                "defense in depth gap",
            )
            return any(p in desc for p in carve_phrases) and any(p in desc for p in did_phrases)

        # Informational-absence filter: drop Informational findings that
        # describe an absence ("not applicable", "no X in this codebase",
        # "delegated to", etc.) rather than a real code defect. Per the
        # severity calibration in the audit prompt, Informational is
        # reserved for the downgrade-from-Low case — a real bug with no
        # exploit path. Absences belong in N/A coverage, not the findings
        # list. This catches Informational findings that slipped past the
        # audit prompt's rule.
        def _is_informational_absence(finding):
            sev = (finding.get("severity") or "").strip().lower()
            if sev not in ("info", "informational"):
                return False

            title = (finding.get("title") or "").lower()
            desc = (finding.get("description") or "").lower()
            body = f"{title}\n{desc}"
            if not body.strip():
                return False

            # Phrase families that indicate absence rather than defect.
            # Sourced empirically from absence-flavored Informational
            # findings observed across audit runs.
            absence_phrases = (
                "not applicable",
                "requirement not applicable",
                "feature absent",
                "feature is not present",
                "not implemented",
                "is not present in",
                "no relevant code",
                "out of scope",
                "delegated to",
                "absence of",
                "no auth surface",
                "no remote attack surface",
                "registers no",
                "opens no connections",
                "no outbound calls",
                "stub package",
                "interface package",
                "placeholder",
            )
            if any(p in body for p in absence_phrases):
                return True

            # "No X in/of/from Y" / "no X present" / "no X to inventory"
            # pattern. Captures phrasings like "No multi-stage
            # canonicalization", "No cookie operations in provided
            # codebase", "No dynamic code execution primitives in the
            # CLI". Word-boundary on "no" so it doesn't fire on "no
            # clear attack scenario" or "no concrete exploit", which
            # describe DEFECTS rather than absences.
            import re
            if re.search(
                r"\bno\s+[a-z][a-z0-9_\- ]{2,40}\s+(in|of|from|present|to inventory|to validate|to review)\b",
                body,
            ):
                return True

            # NOTE: previously this helper also dropped findings whose
            # `files` / `affected_files` field was empty, on the theory
            # that real defects always point at code. That heuristic
            # was too aggressive: legitimate Informational findings
            # reference code inline in the description (function name,
            # config line, file path in prose) rather than always in
            # the structured field. Removed -- rely on the absence-
            # phrase and no-X-in-Y patterns above, which match the
            # actual absence vocabulary without the false positives.

            return False

        FILTER_PROMPT_TEMPLATE = (
            "You are a security audit triage reviewer.\n\n"
            "You have the project's own Security Profile (synthesized from the "
            "project's documented security stance) and a batch of ASVS audit "
            "reports. For each finding in each report, decide one of:\n\n"
            "- **KEEP**: real, in-scope finding for this project's threat model. "
            "Pass through unchanged.\n"
            "- **DOWNGRADE**: real finding whose root cause is in scope but whose "
            "severity is overstated. Adjust severity and add a one-line note in "
            "the description. Use DOWNGRADE only when the underlying threat is "
            "real for this project — not as a way to keep a scope-carved-out "
            "finding alive at lower severity.\n"
            "- **DROP**: explicitly out of scope per the profile (delegated to "
            "deployment manager, dev-only component, documented design decision, "
            "documentation already exists, ASVS category not applicable). Provide "
            "a one-line reason that cites the profile section.\n\n"
            "**Distinguishing DROP from DOWNGRADE**: ask whether the profile "
            "addresses the finding's ROOT CAUSE (the data flow, the trust "
            "assumption, the threat-model premise) or only its severity. If "
            "the profile makes the threat premise moot — for example, the "
            "finding's exploit requires an untrusted data path that the "
            "profile documents as not existing, or a trust boundary the "
            "profile documents as not crossed — that is DROP. If the profile "
            "reduces but does not eliminate the practical impact — for "
            "example, the exploit requires authenticated access or a "
            "deployer-controlled precondition that does not eliminate the "
            "underlying defect — that is DOWNGRADE.\n\n"
            "**Authenticated is not the same as trusted with everything.** When "
            "the profile lists authenticated roles (committers, project "
            "participants, release managers, members) as trusted, that means "
            "trusted to act within THEIR OWN permissions — not trusted to act "
            "against other users or other projects. \"Requires an authenticated "
            "user\" is never, by itself, a reason to DROP. KEEP (or DOWNGRADE) a "
            "finding when an authenticated actor could: affect another user's "
            "session, browser or data (for example, a link or content they store "
            "that is rendered to other users); read or change another project's, "
            "committee's or user's resources; or do something their role does "
            "not permit. DROP on trust grounds only when the actor would already "
            "need a role that grants the capability outright (an administrator "
            "doing what administrators may do). This rule takes precedence over "
            "the trust-boundary examples above and below.\n\n"
            "**A DROP must quote the profile.** Every dropped finding needs a "
            "`profile_quote`: a short verbatim run of words (5-15) copied from the "
            "Project Security Profile above, from the line that authorizes the "
            "drop. If no line in the profile says it, you may not DROP -- KEEP, or "
            "DOWNGRADE if the profile bounds the impact. Do not invent a basis: "
            "\"feature request\", \"not a vulnerability\", \"by design\" and "
            "\"architectural preference\" are not grounds for a drop unless the "
            "profile itself says so. Citing an audit_guidance document by filename "
            "is also acceptable in place of a quote.\n\n"
            "**Delegation covers other systems, not the files under audit.** A "
            "delegation basis (\"delegated to infrastructure\", \"network-level "
            "security\", \"the deployment manager's responsibility\") cannot drop a "
            "finding whose evidence is a file included in this audit -- deployment "
            "configuration supplied with the codebase, such as Puppet manifests, "
            "hiera data, vhost or nginx configuration, Dockerfiles or compose "
            "files. Those files were put in scope deliberately; a defect in them is "
            "this project's to fix. DOWNGRADE if the profile bounds the impact, but "
            "do not DROP.\n\n"
            "**Defense-in-depth is not an escape hatch.** When a finding's "
            "premise is carved out by the profile (no untrusted data path "
            "exists, the surface is configuration-only, the component is "
            "dev-only, the concern is delegated to the deployer), the correct "
            "action is DROP. Recasting such a finding as a Low 'defense-in-"
            "depth gap' is forbidden. If you find yourself writing a "
            "downgrade note of the shape \"profile says X is out of scope, "
            "BUT as defense-in-depth...\" or \"trust boundary excludes this, "
            "HOWEVER...\" or \"DOWNGRADED to Low because [profile carve-out], "
            "but...\" — stop and use DROP instead. The finding's own "
            "acknowledgement of the carve-out is itself evidence the carve-out "
            "applies; do not then resurrect the finding at lower severity. "
            "Library-improvement suggestions that would be nice to have but "
            "are not vulnerabilities under the project's threat model belong "
            "in DROP with a reason like 'feature request, not vulnerability "
            "per profile carve-out', not in DOWNGRADE.\n\n"
            "For every DROP, also assign a CONFIDENCE level:\n"
            "- **high**: the profile EXPLICITLY addresses this finding type (e.g. "
            "the profile literally says 'TLS is deployment manager's responsibility' "
            "and the finding is about TLS).\n"
            "- **medium**: the profile implies the finding is out of scope but "
            "doesn't directly name it.\n"
            "- **low**: dropping based on a more general inference. Queued for "
            "human review.\n\n"
            "When a DROP reflects a project decision, also promote that decision "
            "to the section's positive-controls list.\n\n"
            "If ALL findings in a section drop, change the ASVS status from "
            "Fail/Partial to N/A or Pass as appropriate.\n\n"
            "If the profile does not explicitly OR implicitly address a finding, "
            "KEEP it. Do NOT drop on speculation alone.\n\n"
            "Output STRICTLY this JSON (no prose, no markdown fences):\n\n"
            "{\n"
            '  "reports": [\n'
            "    {\n"
            '      "key": "<original report key>",\n'
            '      "asvs_section": "<X.Y.Z>",\n'
            '      "asvs_status": "<Pass|Partial|Fail|N/A>",\n'
            '      "kept_findings": [ { ...full finding object, unchanged or downgraded... } ],\n'
            '      "dropped_findings": [\n'
            '        {"original_id": "...", "title": "...", "severity": "...",\n'
            '         "reason": "<cite profile section>",\n'
            '         "profile_quote": "<5-15 words copied verbatim from the profile>",\n'
            '         "confidence": "<high|medium|low>"}\n'
            "      ],\n"
            '      "promoted_positive_controls": [\n'
            '        {"control": "<description>", "source": "Dropped finding <id>"}\n'
            "      ]\n"
            "    }\n"
            "  ]\n"
            "}\n\n"
            "Preserve finding fields verbatim when keeping. Required keep-fields: "
            "finding_id, title, severity, description, recommended_remediation, "
            "asvs_section, affected_files, cwe (if present).\n\n"
            "═══ PROJECT SECURITY PROFILE ═══\n\n"
            "{profile}\n\n"
            "═══ ASVS AUDIT REPORTS — CHAPTER {chapter} ═══\n\n"
            "{reports}\n"
        )

        # Everything before the reports -- instructions, output schema, and
        # the project's security profile -- is identical for every batch, and
        # the profile is large. Split it off as cache_prefix (a cache_control
        # block on Claude; prepended text elsewhere) so only the chapter and
        # its reports travel per call. The head is trimmed of its trailing
        # "\n\n" because llm_service joins prefix and message with exactly
        # that, so a non-caching model receives the same bytes as before.
        _reports_marker = FILTER_PROMPT_TEMPLATE.index("═══ ASVS AUDIT REPORTS")
        FILTER_PREFIX = (FILTER_PROMPT_TEMPLATE[:_reports_marker]
                         .rstrip("\n")
                         .replace("{profile}", profile))
        FILTER_TAIL_TEMPLATE = FILTER_PROMPT_TEMPLATE[_reports_marker:]
        _FILTER_PROMPT_FP = hashlib.sha256(FILTER_PROMPT_TEMPLATE.encode("utf-8")).hexdigest()[:8]

        _KEPT_FULL = ('      "kept_findings": [ { ...full finding object, unchanged or downgraded... } ],\n')
        _KEPT_DEC = ('      "kept_findings": [ {"finding_id": "<the Finding ID as given>", '
                     '"severity": "<unchanged, or the new severity for a DOWNGRADE>", '
                     '"note": "<one-line downgrade note, or empty>"} ],\n')
        _KEEP_FIELDS = ("Preserve finding fields verbatim when keeping. Required keep-fields: "
                        "finding_id, title, severity, description, recommended_remediation, "
                        "asvs_section, affected_files, cwe (if present).\n\n")
        _KEEP_IDS = ("Every finding carries a **Finding ID**. Refer to findings ONLY by that id: "
                     "list each kept finding as its id, its severity and, for a DOWNGRADE, a "
                     "one-line note. Do not copy any other field; the pipeline fills them in "
                     "from the report. List every finding you keep: a finding you leave out of "
                     "both lists is kept unchanged.\n\n")
        FILTER_PROMPT_TEMPLATE_DEC = (FILTER_PROMPT_TEMPLATE.replace(_KEPT_FULL, _KEPT_DEC)
                                      .replace(_KEEP_FIELDS, _KEEP_IDS))
        if FILTER_PROMPT_TEMPLATE_DEC == FILTER_PROMPT_TEMPLATE:
            # The schema text moved: no decision mode rather than a wrong one.
            _canon = {}
        _reports_marker_dec = FILTER_PROMPT_TEMPLATE_DEC.index("═══ ASVS AUDIT REPORTS")
        FILTER_PREFIX_DEC = (FILTER_PROMPT_TEMPLATE_DEC[:_reports_marker_dec]
                             .rstrip("\n").replace("{profile}", profile))
        FILTER_TAIL_TEMPLATE_DEC = FILTER_PROMPT_TEMPLATE_DEC[_reports_marker_dec:]
        _FILTER_PROMPT_FP_DEC = hashlib.sha256(FILTER_PROMPT_TEMPLATE_DEC.encode("utf-8")).hexdigest()[:8]

        def _pp_for(key):
            return _FILTER_PROMPT_FP_DEC if key in _canon else _FILTER_PROMPT_FP

        # PER-REPORT RESULTS, REUSED WITHIN A RUN. A report triaged by an
        # only_passes call earlier in this run is not sent again, provided
        # the report, the profile and the prompt are all unchanged.
        _rep_ns = data_store.use_namespace(f"relevance-filter-reports:{output_directory}")
        try:
            _rep_all = _rep_ns.get_all() or {}
        except Exception:
            _rep_all = {}

        def _src_sha(key):
            v = reports_all.get(key)
            if isinstance(v, dict):
                v = v.get("report") or v.get("content") or v.get("body") or json.dumps(v)
            return hashlib.sha256(str(v or "").encode("utf-8")).hexdigest()[:16]

        _reused = {}
        for _ch, _ks in batches:
            for _k in _ks:
                _v = _rep_all.get(_k)
                if (isinstance(_v, dict) and isinstance(_v.get("rep"), dict)
                        and _v.get("src") == _src_sha(_k) and _v.get("ph") == profile_hash
                        and _v.get("pp") == _pp_for(_k)):
                    _reused[_k] = _v["rep"]
        if _reused:
            batches = [(_ch, [k for k in _ks if k not in _reused
                              and k.split("#part")[0] not in _reused]) for _ch, _ks in batches]
            batches = [(_ch, _ks) for _ch, _ks in batches if _ks]
            print(f"[filter] {len(_reused)} report(s) already triaged earlier in this run; "
                  f"{sum(len(_ks) for _, _ks in batches)} left in {len(batches)} batch(es)",
                  flush=True)

        def _rebuild_from_decisions(key, rep):
            """Full kept findings for a decisions-only answer, from the report."""
            found = {f["finding_id"].upper(): f for f in _canon.get(key, [])}
            dropped_ids = {str(d.get("original_id") or d.get("finding_id") or "").strip().upper()
                           for d in (rep.get("dropped_findings") or []) if isinstance(d, dict)}
            kept, seen = [], set()
            for kd in rep.get("kept_findings") or []:
                fid = str((kd or {}).get("finding_id") or (kd or {}).get("id") or "").strip().upper() \
                    if isinstance(kd, dict) else str(kd).strip().upper()
                base = found.get(fid)
                if not base or fid in seen:
                    continue
                seen.add(fid)
                f = dict(base)
                if isinstance(kd, dict):
                    sev = str(kd.get("severity") or "").strip()
                    if sev and sev.lower() != str(base.get("severity", "")).lower():
                        f["severity"] = sev.title()
                    note = " ".join(str(kd.get("note") or "").split())
                    if note:
                        f["description"] = (f.get("description") or "").rstrip() + f"\n\n*Triage:* {note}"
                kept.append(f)
            silent = [f for fid, f in found.items() if fid not in seen and fid not in dropped_ids]
            if silent:
                print(f"[filter]   {key}: {len(silent)} finding(s) neither kept nor dropped "
                      f"by triage; kept unchanged", flush=True)
                kept += [dict(f) for f in silent]
            for d in rep.get("dropped_findings") or []:
                if isinstance(d, dict):
                    b0 = found.get(str(d.get("original_id") or "").strip().upper())
                    if b0:
                        d.setdefault("title", b0["title"])
                        d.setdefault("severity", b0["severity"])
            return dict(rep, kept_findings=kept)

        sem = _asyncio.Semaphore(FILTER_CONCURRENCY)
        per_key_results = {}
        failed_batches = []

        async def filter_batch(batch_idx, chapter, keys):
            async with sem:
                reports = {}
                for key in keys:
                    content = _virtual.get(key) or _read_ns_value(reports_ns, key)
                    if content:
                        reports[key] = content
                if not reports:
                    return batch_idx, chapter, keys, None, "empty batch"

                # The prompt's fingerprint is part of the key: a changed triage
                # rule must not be answered from decisions cached under the old
                # one (same bug class as #26 in audit and bundle).
                _dec = all(k in _canon for k in reports)
                _tail_t = FILTER_TAIL_TEMPLATE_DEC if _dec else FILTER_TAIL_TEMPLATE
                _prefix_t = FILTER_PREFIX_DEC if _dec else FILTER_PREFIX
                blob = json.dumps({"ph": profile_hash,
                                   "pp": _FILTER_PROMPT_FP_DEC if _dec else _FILTER_PROMPT_FP,
                                   "r": reports}, sort_keys=True)
                batch_hash = hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]
                batch_cache_key = f"filter:{chapter}:{batch_hash}"

                try:
                    cached = cache_ns.get(batch_cache_key)
                except Exception:
                    cached = None
                if cached and isinstance(cached, dict) and cached.get("reports"):
                    print(f"[filter] batch {batch_idx + 1}/{len(batches)} ch{chapter}: cache hit ({len(reports)} reports)")
                    return batch_idx, chapter, keys, cached, None

                reports_section = "\n\n---\n\n".join(
                    f"## Report: {k}\n\n{v}" for k, v in reports.items()
                )
                prompt = (_tail_t
                          .replace("{chapter}", chapter)
                          .replace("{reports}", reports_section))

                print(f"[filter] batch {batch_idx + 1}/{len(batches)} ch{chapter}: "
                      f"triaging {len(reports)} reports{' (decisions only)' if _dec else ''} "
                      f"({len(_prefix_t) + 2 + len(prompt)} chars)...")

                try:
                    raw, _ = await call_llm(
                        provider=TRIAGE["provider"],
                        model=TRIAGE["model"],
                        messages=[{"role": "user", "content": prompt}],
                        parameters=TRIAGE["params"],
                        timeout=TRIAGE["timeout"],
                        cache_prefix=_prefix_t, **_stream_kw(TRIAGE))
                except Exception as e:
                    return batch_idx, chapter, keys, None, f"LLM call failed: {e}"

                obj_text = _extract_json_object(raw)
                if not obj_text:
                    return batch_idx, chapter, keys, None, "no JSON in response"
                try:
                    parsed = json.loads(obj_text)
                except json.JSONDecodeError as e:
                    # Gemma's near-JSON (regex backslashes, raw newlines,
                    # unescaped quotes): batch 20 of the 2026-11-07 run failed
                    # twice on "Invalid \escape" and went out untriaged.
                    try:
                        parsed = json.loads(_repair_json_text(obj_text))
                        print(f"[filter]   batch {batch_idx + 1}: repaired malformed JSON",
                              flush=True)
                    except json.JSONDecodeError:
                        return batch_idx, chapter, keys, None, f"JSON parse failed: {e}"

                if not isinstance(parsed, dict) or "reports" not in parsed:
                    return batch_idx, chapter, keys, None, "missing 'reports' key"

                try:
                    cache_ns.set(batch_cache_key, parsed)
                except Exception as e:
                    print(f"[filter]   WARN: batch cache write failed: {e}")

                return batch_idx, chapter, keys, parsed, None

        gather_results = await _asyncio.gather(*[
            filter_batch(i, chapter, keys) for i, (chapter, keys) in enumerate(batches)
        ])

        # One retry for failed batches. A failed batch means its reports go out
        # untriaged -- findings the profile would have dropped stay in, and the
        # drop log under-reports -- and the usual causes (a timeout under load,
        # one malformed answer) clear on a second attempt. Run 2026-09-29 lost
        # 2 of 39 batches this way. Retries run sequentially, after the first
        # wave has freed the tier's concurrency.
        _retry = [(i, ch, ks) for i, ch, ks, res, e in gather_results if e or res is None]
        _retried = {}
        if _retry:
            print(f"[filter] retrying {len(_retry)} failed batch(es) sequentially", flush=True)
            for _i, _ch, _ks in _retry:
                try:
                    _r = await filter_batch(_i, _ch, _ks)
                    if _r[3] is not None and not _r[4]:
                        _retried[_i] = _r
                        print(f"[filter]   batch {_i + 1} (ch{_ch}) succeeded on retry", flush=True)
                except Exception as _re:
                    print(f"[filter]   batch {_i + 1} (ch{_ch}) retry raised "
                          f"{type(_re).__name__}: {_re}", flush=True)
        gather_results = [_retried.get(r[0], r) for r in gather_results]

        for batch_idx, chapter, keys, result, err in gather_results:
            if err or result is None:
                print(f"[filter] batch {batch_idx + 1} (ch{chapter}) failed "
                      f"(after retry): {err}")
                failed_batches.append((chapter, keys, err))
                continue
            for rep in result.get("reports", []) or []:
                k = rep.get("key")
                if not k:
                    continue
                # A part sent alone may come back under its report's key.
                if k not in keys and len(keys) == 1 and keys[0] in _virtual:
                    k = keys[0]
                if k in _canon and isinstance(rep, dict):
                    rep = _rebuild_from_decisions(k, rep)
                per_key_results[k] = rep

        # Join the parts of a split report. If any part failed, the report
        # has no result and passes through untriaged, as a failed batch does.
        for _real, _vks in _parts_of.items():
            _reps = [per_key_results.pop(_v, None) for _v in _vks]
            if _real in _reused:
                continue
            if any(r is None for r in _reps):
                print(f"[filter] {_real}: {sum(r is None for r in _reps)} of {len(_vks)} part(s) "
                      f"failed; the report passes through untriaged", flush=True)
                continue
            _m = dict(_reps[0])
            _m["key"] = _real
            for _fld in ("kept_findings", "dropped_findings", "promoted_positive_controls"):
                _m[_fld] = [x for r in _reps for x in (r.get(_fld) or [])]
            _st = [str(r.get("asvs_status") or "") for r in _reps]
            for _w in ("Fail", "Partial", "Pass", "N/A"):
                if any(s.lower() == _w.lower() for s in _st):
                    _m["asvs_status"] = _w
                    break
            per_key_results[_real] = _m

        _new = {k: {"src": _src_sha(k), "ph": profile_hash, "pp": _pp_for(k), "rep": r}
                for k, r in per_key_results.items() if k in reports_all and k not in _reused}
        if _new:
            try:
                _rep_ns.set_many(_new)
            except Exception as e:
                print(f"[filter] WARN: could not save per-report results ({e})", flush=True)
        for k, r in _reused.items():
            per_key_results.setdefault(k, r)

        if only_passes:
            _msg = (f"Relevance filter (only {', '.join(sorted(only_passes))}): triaged "
                    f"{len(_new)} report(s), {len(_reused)} already done, "
                    f"{len(failed_batches)} batch(es) failed; results saved for the full step.")
            print(f"[filter] {_msg}", flush=True)
            return {"outputText": _msg}

        # ═══════════════════════════════════════════════════════════════
        # PHASE 3 — Write filtered reports + 4 artifacts
        # ═══════════════════════════════════════════════════════════════
        print(f"\n[filter] === Phase 3: Writing filtered reports to {filtered_ns_name} ===")

        total_kept = 0
        total_dropped = 0
        unsubstantiated_drops = 0
        # Normalized profile text, for checking that a drop's profile_quote
        # really appears in the profile rather than being invented.
        _profile_norm = re.sub(r"\s+", " ", (profile or "")).lower()
        sections_written = 0
        sections_passthrough = 0
        coverage_banners_kept = 0
        all_drop_entries = []
        # THE TRIAGE ANSWER IS ALREADY THE EXTRACTION. Triage reads each
        # report and returns its findings as JSON (title, severity,
        # description, remediation, files, CWE), and the filtered report is
        # rendered from that JSON. Consolidation then sent the rendered
        # report back to a model to turn it into the same JSON again: 121
        # extraction calls on a 1,000-file Java project. The JSON is now kept beside the
        # report, with a hash of the report it belongs to, and consolidation
        # uses it when the hash matches.
        _structured = {}
        _structured_ns_name = f"audit-reports-structured:{output_directory}"

        for key in section_keys:
            rep = per_key_results.get(key)
            if rep is None:
                # Pass-through: source content from the pre-loaded
                # reports_all dict rather than a fresh ns.get(key).
                raw = reports_all.get(key)
                if raw is not None:
                    if isinstance(raw, dict):
                        original = raw.get("report") or raw.get("content") or raw.get("body") or json.dumps(raw)
                    else:
                        original = raw if isinstance(raw, str) else str(raw)
                else:
                    original = None
                if original is not None:
                    try:
                        filtered_ns.set(key, original)
                        sections_passthrough += 1
                    except Exception as e:
                        print(f"[filter] WARN: failed to pass-through {key}: {e}")
                        continue
                    # A canonical report that passes through untriaged (its
                    # triage failed, or one of its parts did) still has
                    # findings code can read. Without this, consolidation
                    # sent the whole report to a model to extract them, and a
                    # report that was too big to triage was too big for that
                    # too: a serving repo 2.2.2 (1.5M chars) and a 17k-file gateway 2.2.1 ended in
                    # "Reports Not Included in Consolidation".
                    _cf = _canon.get(key)
                    if _cf is None and key not in _no_findings_set:
                        _cf = _canonical_findings(original)
                    if _cf:
                        _vm = re.search(r"\*\*Verdict:\*\*\s*(Pass|Fail|Partial|N/A|INCONCLUSIVE)", original)
                        _sm = re.search(r"(\d+\.\d+\.\d+)\.md$", key)
                        _structured[key] = {
                            "md_sha": hashlib.sha256(original.encode("utf-8")).hexdigest()[:16],
                            "extracted": {
                                "source_report": key,
                                "asvs_section": _sm.group(1) if _sm else "",
                                "asvs_section_title": "",
                                "asvs_status": _vm.group(1) if _vm else "Fail",
                                "findings": _cf,
                                "positive_controls": [],
                                "_from": "relevance_filter (untriaged)",
                            },
                        }
                continue

            section_id = rep.get("asvs_section", "")
            if not section_id:
                m = re.search(r'(\d+\.\d+\.\d+)\.md$', key)
                section_id = m.group(1) if m else ""
            new_status = rep.get("asvs_status", "")
            kept = rep.get("kept_findings", []) or []
            dropped = rep.get("dropped_findings", []) or []
            promoted = rep.get("promoted_positive_controls", []) or []

            # Safety net: catch defense-in-depth escape-hatch downgrades the
            # prompt rule missed. These get moved from kept to dropped with
            # confidence=medium so a human reviewer can see them in the
            # review queue and confirm the post-pass got it right.
            escape_hatch_drops = []
            survivors = []
            for f in kept:
                if _is_did_escape_hatch(f):
                    escape_hatch_drops.append(f)
                else:
                    survivors.append(f)
            if escape_hatch_drops:
                kept = survivors
                for f in escape_hatch_drops:
                    dropped.append({
                        "original_id": f.get("finding_id") or f.get("id") or "?",
                        "title": f.get("title", "?"),
                        "severity": f.get("severity", "?"),
                        "reason": (
                            "defense-in-depth escape hatch: finding "
                            "acknowledges a profile carve-out applies but was "
                            "kept at Low with DiD framing. Filter prompt rule "
                            "requires DROP in this case; post-pass corrected. "
                            "Queued for review."
                        ),
                        "confidence": "medium",
                    })
                print(f"[filter] {key}: post-pass dropped "
                      f"{len(escape_hatch_drops)} defense-in-depth escape-hatch "
                      f"finding(s)")

            # Informational-absence safety net. Audit prompt asks the
            # model to route absences to N/A coverage rather than emit
            # Info findings, but enforce structurally too in case any
            # slip through. Absence-flavored Informational findings get
            # moved from kept to dropped with confidence=high so they
            # surface in the drop log but do not clutter the review
            # queue (the absence regex/phrase set is empirical and
            # well-tested, not speculative).
            absence_drops = []
            survivors = []
            for f in kept:
                if _is_informational_absence(f):
                    absence_drops.append(f)
                else:
                    survivors.append(f)
            if absence_drops:
                kept = survivors
                for f in absence_drops:
                    dropped.append({
                        "original_id": f.get("finding_id") or f.get("id") or "?",
                        "title": f.get("title", "?"),
                        "severity": f.get("severity", "?"),
                        "reason": (
                            "informational-absence: finding describes "
                            "non-applicability of a requirement rather than "
                            "a concrete code defect. Belongs in N/A coverage "
                            "per the audit prompt's severity calibration "
                            "rules. Filter dropped structurally."
                        ),
                        "confidence": "high",
                    })
                print(f"[filter] {key}: post-pass dropped "
                      f"{len(absence_drops)} informational-absence "
                      f"finding(s)")

            total_kept += len(kept)
            total_dropped += len(dropped)

            # Unsubstantiated-drop safety net. On run 2026-09-29 twelve
            # findings were dropped as "feature request, not vulnerability per
            # profile carve-out" -- a carve-out that appears nowhere in the
            # profile -- and five more, including a Medium about unencrypted
            # secrets backups, were dropped as infrastructure's problem despite
            # resting on deployment config supplied to the audit.
            #
            # A drop is substantiated when its profile_quote really appears in
            # the profile, or when its reason cites an audit_guidance document.
            # Anything else keeps its drop -- the triage output carries no
            # finding body, so it cannot be restored here -- but is forced to
            # low confidence and relabelled, which puts it in the review queue
            # instead of disappearing quietly.
            for d in dropped:
                _q = re.sub(r"\s+", " ", str(d.get("profile_quote") or "")).strip().strip('"\'')
                _reason = str(d.get("reason") or "")
                _cites_guidance = bool(re.search(r"[\w.-]+\.md\b", _reason))
                _quoted = len(_q) >= 20 and _q.lower() in _profile_norm
                if not (_quoted or _cites_guidance):
                    d["confidence"] = "low"
                    d["reason"] = ("UNSUBSTANTIATED (no profile quote): " + _reason)[:600]
                    unsubstantiated_drops += 1

            for d in dropped:
                all_drop_entries.append({
                    "section": section_id,
                    "finding_id": d.get("original_id") or d.get("id") or "?",
                    "title": d.get("title", "?"),
                    "severity": d.get("severity", "?"),
                    "reason": d.get("reason", "(no reason given)"),
                    "confidence": (d.get("confidence") or "high").lower(),
                })

            _banner = _coverage_banner(reports_all.get(key))
            if _banner:
                coverage_banners_kept += 1
            new_md = _banner + _rebuild_report_md(section_id, new_status, kept,
                                                  dropped, promoted)
            # asvs_bundle's SECTION PARSE FAILED marker says the section has
            # no verdict of its own. The rebuild above would drop it, and
            # consolidation, which reads this namespace, would then take the
            # triage model's status as the verdict. Keep it at the top.
            if "SECTION PARSE FAILED \u2014 DO NOT READ AS CLEAN" in str(reports_all.get(key) or ""):
                new_md = ("> **\u26a0\ufe0f SECTION PARSE FAILED \u2014 DO NOT READ AS CLEAN.** "
                          "The audit could not split this section out of its bundle's "
                          "analysis; the findings below are from that analysis, and the "
                          "status is not a verdict.\n\n" + new_md)
            try:
                filtered_ns.set(key, new_md)
                sections_written += 1
            except Exception as e:
                print(f"[filter] WARN: failed to write {key}: {e}")
                continue
            _structured[key] = {
                "md_sha": hashlib.sha256(new_md.encode("utf-8")).hexdigest()[:16],
                "extracted": {
                    "source_report": key,
                    "asvs_section": section_id,
                    "asvs_section_title": "",
                    "asvs_status": new_status or "Unknown",
                    "findings": [dict(f, asvs_section=(f.get("asvs_section") or section_id))
                                 for f in kept if isinstance(f, dict)],
                    "positive_controls": [
                        {"control": p.get("control") or p.get("description") or "",
                         "evidence": p.get("source") or "", "files": []}
                        for p in promoted if isinstance(p, dict)],
                    "_from": "relevance_filter",
                },
            }

        try:
            _sns = data_store.use_namespace(_structured_ns_name)
            try:
                _sns.clear()
            except Exception:
                pass
            if _structured:
                _sns.set_many(_structured)
            print(f"[filter] structured results for {len(_structured)} triaged report(s) "
                  f"saved to {_structured_ns_name} for consolidation", flush=True)
        except Exception as e:
            print(f"[filter] WARN: could not save structured results ({type(e).__name__}: {e}); "
                  f"consolidation will extract those reports itself", flush=True)

        if unsubstantiated_drops:
            print(f"[filter] {unsubstantiated_drops} drop(s) cited no profile text and no "
                  f"guidance file; forced to low confidence for review", flush=True)
        drop_log_md = _build_drop_log_md(all_drop_entries, profile_hash)
        # Memory guidance a drop cites counts as used (scans that remember):
        # the guidance list shows how many runs cited each entry.
        _mem = globals().get("memory")
        if _mem is not None and getattr(_mem, "enabled", False):
            _cited_ids = sorted({m for e in all_drop_entries
                                 for m in re.findall(r"memory-(mem-[a-z0-9][a-z0-9._-]*?)\.md",
                                                     e.get("reason") or "")})
            if _cited_ids:
                try:
                    await _mem.used(_cited_ids, "cited")
                    print(f"[filter] drops cited {len(_cited_ids)} memory guidance "
                          f"entr{'y' if len(_cited_ids) == 1 else 'ies'}", flush=True)
                except Exception as _me:
                    print(f"[filter] WARN: could not record cited guidance ({_me})", flush=True)
        # Extract bare filenames of uploaded audit_guidance docs so the
        # suggested-guidance builder can recognize paraphrased citations
        # that drop the `audit_guidance:{ns}::` prefix (the LLM writes
        # the citation either form when generating drop reasons).
        known_guidance_filenames = {
            label.split("::", 1)[1]
            for label in policy_docs
            if label.startswith("audit_guidance:") and "::" in label
        }
        suggested_md = await _build_suggested_guidance_md(
            all_drop_entries,
            known_guidance_filenames=known_guidance_filenames,
        )
        review_md = _build_review_queue_md(all_drop_entries, profile_hash)

        # If any guidance namespaces were rejected as cross-project
        # leakage, prepend a visible banner to the security profile
        # artifact so the operator notices when looking at filter
        # output (rejection is also logged to stdout during run).
        if rejected_guidance_namespaces and owner_repo_root:
            base_part = owner_repo_root.split("/", 1)[-1]
            banner_lines = [
                "> ⚠️  **Guidance namespace mismatch — content rejected**",
                ">",
                f"> The filter rejected {len(rejected_guidance_namespaces)} "
                f"`audit_guidance:*` namespace(s) because their project "
                f"component does not match this repo "
                f"(`{owner_repo_root}`):",
                ">",
            ]
            for gns, project in rejected_guidance_namespaces:
                banner_lines.append(
                    f"> - `{gns}` (project=`{project}`)"
                )
            banner_lines.extend([
                ">",
                "> Guidance from these namespaces was **not loaded**, "
                "and policies from those projects did not affect this "
                "run's drops. If intentional cross-project reuse, "
                "rename the namespace to match this repo basename or "
                "org. Otherwise, set "
                f"`supplementalData=audit_guidance:{base_part}` in "
                f"the orchestrator input for the correct namespace.",
                "",
                "",
            ])
            profile = "\n".join(banner_lines) + profile

        artifacts = {
            "_security_profile.md": profile,
            "_filter_drop_log.md": drop_log_md,
            "_suggested_audit_guidance.md": suggested_md,
            "_review_queue.md": review_md,
        }
        # Bulk-write the 4 artifacts in one round trip rather than four
        # individual set() calls.
        try:
            filtered_ns.set_many(artifacts)
        except Exception as e:
            print(f"[filter] WARN: set_many for artifacts failed; falling back to per-key: {e}")
            for fname, body in artifacts.items():
                try:
                    filtered_ns.set(fname, body)
                except Exception as ee:
                    print(f"[filter] WARN: failed to write artifact {fname}: {ee}")

        # ═══════════════════════════════════════════════════════════════
        # PHASE 4 — Push artifacts to private repo (optional)
        # ═══════════════════════════════════════════════════════════════
        pushed = []
        push_skipped_reason = None
        if private_repo and pat:
            print(f"\n[filter] === Phase 4: Pushing artifacts to {private_repo}/{output_directory} ===")
            for fname, body in artifacts.items():
                path = f"{output_directory.rstrip('/')}/{fname}"
                ok = await _push_to_private_repo(
                    path, body,
                    f"asvs_relevance_filter: update {fname} [source: {source_id}]",
                )
                if ok:
                    pushed.append(fname)
                    print(f"[filter]   pushed {path}")
                else:
                    print(f"[filter]   FAILED to push {path}")
        else:
            push_skipped_reason = (
                "private_repo not provided" if not private_repo
                else "pat not provided"
            )
            print(f"\n[filter] === Phase 4 skipped ({push_skipped_reason}) ===")

        review_count = len([e for e in all_drop_entries
                            if e.get("confidence", "").lower() in ("medium", "low")])

        summary_lines = [
            "asvs_relevance_filter complete.",
            f"  source reports:       {len(section_keys)}",
            f"  filtered & written:   {sections_written}",
            f"  passed through:       {sections_passthrough}",
            f"  coverage caveats kept: {coverage_banners_kept}",
            f"  failed batches:       {len(failed_batches)}",
            f"  findings kept:        {total_kept}",
            f"  findings dropped:     {total_dropped}",
            f"  drops needing review: {review_count}",
            f"  policy docs used:     {len(policy_docs)} ({github_root_hits} from GitHub repo root)",
            f"  profile hash:         {profile_hash}",
            f"  filtered namespace:   {filtered_ns_name}",
        ]
        if pushed:
            summary_lines.append(
                f"  pushed to:            {private_repo}/{output_directory}/ "
                f"({len(pushed)} artifacts)"
            )
        elif push_skipped_reason:
            summary_lines.append(f"  private repo push:    skipped ({push_skipped_reason})")

        summary = "\n".join(summary_lines) + "\n"
        print("\n" + summary)

        return {
            "outputText": summary,
            "filteredReportsNamespace": filtered_ns_name,
        }

    except Exception as e:
        import traceback as _tb
        err_type = type(e).__name__
        err_msg = str(e) or "(no message)"
        tb_str = _tb.format_exc()
        print(f"\n!!! asvs_relevance_filter FATAL: {err_type}: {err_msg}", flush=True)
        print(f"Traceback:\n{tb_str}", flush=True)
        return {
            "outputText": f"Error: asvs_relevance_filter raised {err_type}: {err_msg}\n\n{tb_str}"
        }
    finally:
        try:
            await http_client.aclose()
        except Exception:
            pass
