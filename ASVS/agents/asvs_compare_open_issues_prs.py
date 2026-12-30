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

# asvs_compare_open_issues_prs
#
# Runs after consolidation. For each finding in the consolidated report,
# decides whether an OPEN issue already tracks it or an OPEN pull request
# already addresses it, using the commit-pinned snapshot produced by
# asvs_fetch_issues_prs. Emits an annotation report; it does NOT modify or
# delete findings (annotate-and-link, never suppress — a wrongly-hidden
# finding is worse than a duplicate).
#
# Pipeline position: orchestrator calls this after asvs_consolidate succeeds.
# It reads the rendered consolidated.md from the reports namespace (the
# findings already live there as "#### FINDING-NNN" blocks with an attribute
# table carrying Severity / CWE / Files), and the snapshot from
# issues_prs:{repo}@{sha}.
#
# Two-stage matching (keeps cost bounded — never all-pairs LLM):
#   1. Deterministic pre-filter per finding -> a few candidate issues/PRs.
#      Signals, strongest first:
#        - file-path overlap (finding Files vs PR changed_files)  [strongest]
#        - CWE match (finding CWE vs issue/PR title+body)
#        - keyword overlap (finding title tokens vs issue/PR title)
#      Only findings with >=1 candidate go to stage 2.
#   2. LLM adjudication (Sonnet) on the candidates for that one finding:
#      "does this issue TRACK / this PR ADDRESS the finding, or is it merely
#       in the same area?" Returns a verdict per candidate.
#
# Outcomes per finding: tracked_by (open issue), addressed_by (open PR),
# or none. "Open PR addresses" always means "fix in flight — verify",
# never "resolved".
#
# Inputs (inputText = JSON object):
#   repo                (required): owner/repo
#   sha                 (required): commit_hash — selects the snapshot
#                                   namespace issues_prs:{repo}@{sha}
#   reports_namespace   (required): where consolidated.md lives
#   consolidated_key    (optional, default "consolidated.md")
#   max_candidates_per_finding (optional, default 5)
#
# Output (outputText = JSON): annotation report (see result shape at end)
# plus a human-readable markdown summary under "report_md".
#
# Models: Sonnet for adjudication only (cheap pre-filter is pure Python).


async def run(input_dict, tools):
    import json
    import os
    import re

    def _err(msg):
        return {"outputText": json.dumps({"error": msg})}

    def _parse_findings(md, re):
        """Parse '#### FINDING-NNN: Title' blocks out of consolidated.md, pulling
        Severity / CWE / Files from the attribute table and the Description text.
        Tolerant of LLM-rendered markdown variation."""
        findings = []
        # Split on the finding headers, keeping the header with its block.
        parts = re.split(r"(?m)^####\s+FINDING-(\d+)\s*:\s*(.+?)\s*$", md)
        # parts = [pre, id1, title1, body1, id2, title2, body2, ...]
        i = 1
        while i + 2 < len(parts) + 1 and i + 2 <= len(parts):
            if i + 2 > len(parts):
                break
            fid_num = parts[i]
            title = parts[i + 1].strip()
            body = parts[i + 2] if i + 2 < len(parts) else ""
            def _field(name):
                m = re.search(rf"(?im)^\s*[|*-]*\s*{name}\s*[:|]\s*(.+?)\s*\|?\s*$", body)
                if m:
                    return m.group(1).strip().strip("|").strip()
                return ""
            severity = _field("Severity")
            # strip emoji/markdown noise from severity
            severity = re.sub(r"[^\w]", "", severity).strip() or severity.strip()
            for sv in ("Critical", "High", "Medium", "Low", "Info", "Informational"):
                if sv.lower() in (severity or "").lower():
                    severity = sv
                    break
            cwe_raw = _field("CWE")
            cwe_m = re.search(r"CWE[-\s]?(\d+)", cwe_raw or body, re.IGNORECASE)
            cwe = f"CWE-{cwe_m.group(1)}" if cwe_m else ""
            files_raw = _field("Files") or _field("File")
            files = []
            for chunk in re.split(r"[,\n]", files_raw):
                c = chunk.strip().strip("`").strip()
                c = re.sub(r"[:\s(].*$", "", c)   # drop :line and trailing
                if c and "/" in c or (c and "." in c):
                    files.append(c)
            # description = first prose paragraph after the table
            desc = ""
            dm = re.search(r"(?is)Description\s*[:|]?\s*(.+?)(?:\n\s*\n|Remediation|####|---)", body)
            if dm:
                desc = re.sub(r"\s+", " ", dm.group(1)).strip()
            findings.append({
                "id": f"FINDING-{fid_num}", "title": title, "severity": severity or "Info",
                "cwe": cwe, "files": files, "description": desc,
            })
            i += 3
        return findings


    # What a match means, and what the pipeline does about it before the
    # patch step says more. One row per match: a finding with an open issue
    # and an open PR has two rows. The patch step fills the last column with
    # its own outcome when it re-links the reports.
    _MEANS = {
        "tracked_by": ("open issue", "already reported"),
        "addressed_by": ("open PR", "fix in flight; verify"),
        "fixed_by": ("closed as completed", "stale, or the fix regressed"),
        "rejected_by": ("closed as not planned", "declined by the project"),
    }
    _PIPELINE = {"addressed_by": "patch skipped", "rejected_by": "patch skipped"}

    def _cell(s):
        return re.sub(r"\s+", " ", str(s or "")).strip().replace("|", "\\|")

    def _match_rows(repo, annotations):
        rows = []
        for a in annotations:
            for r in a.get("same_as") or []:
                rows.append((a["finding_id"], a.get("severity") or "",
                             f"{r['number']} (this run)", "same finding as another in this run",
                             "\u2014", _cell(r.get("why"))))
            for r in a.get("prior") or []:
                pd = a.get("previously_decided") or {}
                if r.get("disposition"):
                    means = f"decided before: {r['disposition'].replace('_', ' ')}"
                    pipe = ("moved to Previously decided" if pd.get("entry") == r.get("entry")
                            and pd.get("applied") else
                            f"left in the report: {pd.get('why_not')}" if pd.get("entry") == r.get("entry")
                            else "\u2014")
                else:
                    means, pipe = "found by an earlier scan, not decided yet", "\u2014"
                rows.append((a["finding_id"], a.get("severity") or "",
                             f"{r['number']} (earlier scan)", means, pipe, _cell(r.get("why"))))
            for kind in ("tracked_by", "addressed_by", "fixed_by", "rejected_by"):
                for r in a.get(kind) or []:
                    state, means = _MEANS[kind]
                    _where = f"{r['repo']}" if r.get("repo") and r["repo"] != repo else ""
                    _ref = f"{_where}#{r['number']}"
                    if r.get("url"):
                        _ref = f"[{_ref}]({r['url']})"
                    rows.append((a["finding_id"], a.get("severity") or "",
                                 f"{_ref} {_cell(r.get('title'))} ({state})",
                                 means, _PIPELINE.get(kind, "\u2014"),
                                 _cell(r.get("why"))))
        return rows

    def _render_md(repo, sha, findings, annotations,
                   n_issues=0, n_prs=0, n_tracked=0, n_addressed=0,
                   n_unaddressed=0, n_closed=0, n_fixed=0, n_rejected=0,
                   repos=None, private_policy=""):
        _repos = repos or [repo]
        lines = ["# Cross-Reference: Findings vs Issues/PRs",
                 f"",
                 f"Repositories: " + ", ".join(f"`{r}`" for r in _repos) + "  ",
                 f"Commit: `{sha}`  ",
                 f"Snapshot: {n_issues} open issue(s), {n_closed} closed "
                 f"issue(s), {n_prs} open PR(s) (pinned to this commit)  ",
                 f""]
        if private_policy:
            lines.append("> **This project requires PRIVATE vulnerability "
                         "reporting.** Its own security policy says:")
            lines.append(">")
            lines.append(f"> > {private_policy}")
            lines.append(">")
            lines.append("> Nothing here is a recommendation to open a public "
                         "issue. The findings are unverified; route anything "
                         "credible through the private channel named above.")
            lines.append("")
        n_matched = len(findings) - n_unaddressed
        lines.append(
            f"**{len(findings)} finding(s): {n_matched} matched an issue or PR, "
            f"{n_unaddressed} matched nothing.** Of the matches, {n_tracked} "
            f"tracked by an open issue, {n_addressed} possibly addressed by an "
            f"open PR, {n_fixed} matching an issue closed as completed, "
            f"{n_rejected} matching an issue closed as not planned.")
        if n_issues == 0:
            lines.append("")
            lines.append(
                "> Note: this repository has **0 open GitHub issues** in the "
                "snapshot. If the project tracks issues elsewhere "
                "(Bugzilla/JIRA), cross-check there.")
        lines.append("")
        rows = _match_rows(repo, annotations)
        if rows:
            lines += ["| Finding | Severity | Matched | What it means | Pipeline | Why it matches |",
                      "|---|---|---|---|---|---|"]
            for fid, sev, ref, means, pipe, why in rows:
                lines.append(f"| {fid} | {sev} | {ref} | {means} | {pipe} | {why or '-'} |")
            lines.append("")
        else:
            lines += ["No finding matched an issue or PR.", ""]
        lines.append("Findings that matched nothing are not listed here; they "
                     "are in consolidated.md and issues.md.")
        return "\n".join(lines) + "\n"


    try:
        input_text = input_dict.get("inputText", "")
        if not input_text:
            return _err("inputText is required (JSON with repo, sha, reports_namespace)")
        try:
            params = json.loads(input_text)
        except Exception as e:
            return _err(f"inputText must be valid JSON: {e}")
        if not isinstance(params, dict):
            return _err("inputText must be a JSON object")

        repo = (params.get("repo") or "").strip().strip("/")
        sha = (params.get("sha") or "").strip()
        reports_namespace = (params.get("reports_namespace") or "").strip()
        consolidated_key = (params.get("consolidated_key") or "consolidated.md").strip()
        max_candidates = int(params.get("max_candidates_per_finding", 5))

        if not repo or not sha or not reports_namespace:
            return _err("repo, sha, and reports_namespace are all required")

        # ----- Load the snapshots -----
        # The audited repo, plus any extra repos whose code was included in the
        # audit (a dependency pulled in through supplementalData). A finding in
        # weblib belongs against weblib's tracker, not the main repo's, and before
        # this the cross-reference only ever read the audited repo's issues, so
        # those findings all read as "candidate for filing".
        _extra = params.get("extra_repos") or []
        _repo_shas = [(repo, sha)] + [(r.get("repo"), r.get("sha") or "")
                                      for r in _extra if isinstance(r, dict) and r.get("repo")]
        issues, prs = [], []
        _snap_names = []
        for _r, _s in _repo_shas:
            _ns_name = f"issues_prs:{_r}@{_s}" if _s else f"issues_prs:{_r}"
            try:
                _ns = data_store.use_namespace(_ns_name)
                _keys = _ns.list_keys()
            except Exception as e:
                print(f"[compare] could not read snapshot {_ns_name} "
                      f"({type(e).__name__}: {e}); skipping", flush=True)
                continue
            if not _keys:
                print(f"[compare] snapshot {_ns_name} is empty; skipping", flush=True)
                continue
            _snap_names.append(_ns_name)
            for k in _keys:
                if k == "__meta__":
                    continue
                try:
                    rec = json.loads(_ns.get(k))
                except Exception:
                    continue
                rec["repo"] = _r          # so a match can name its tracker
                if rec.get("type") == "pr":
                    prs.append(rec)
                elif rec.get("type") == "issue":
                    issues.append(rec)
        if not _snap_names:
            return _err(f"no issue/PR snapshot found for {repo}@{sha} — was "
                        f"asvs_fetch_issues_prs run for this commit?")
        _open_issues = [i for i in issues if (i.get("state") or "open") == "open"]
        _closed_issues = [i for i in issues if i.get("state") == "closed"]
        print(f"[compare] {len(_open_issues)} open and {len(_closed_issues)} closed "
              f"issue(s), {len(prs)} open PR(s) across {len(_snap_names)} repo(s)",
              flush=True)

        # ----- Load findings: prefer the structured JSON that asvs_consolidate
        # persists (clean, has real affected_files + CWE + severity), and fall
        # back to parsing consolidated.md only if that namespace is absent
        # (reports generated before consolidate started persisting). -----
        findings = []
        full_by_id = {}      # the whole structured finding, for the memory copy
        sf_ns_name = f"consolidated_findings:{reports_namespace}"
        try:
            sf_ns = data_store.use_namespace(sf_ns_name)
            raw = sf_ns.get("findings")
            if raw:
                structured = json.loads(raw)
                for f in structured:
                    af = f.get("affected_files") or []
                    files = []
                    for x in af:
                        if isinstance(x, dict):
                            p = x.get("file") or ""
                        else:
                            p = str(x)
                        p = re.sub(r"[:\s(].*$", "", p).strip().strip("`")
                        if p:
                            files.append(p)
                    full_by_id[f.get("global_id") or f.get("finding_id") or "FINDING-?"] = f
                    findings.append({
                        "id": f.get("global_id") or f.get("finding_id") or "FINDING-?",
                        "title": f.get("title") or "",
                        "severity": f.get("severity") or "Info",
                        "cwe": (f.get("cwe") or "").strip() if f.get("cwe") not in (None, "null") else "",
                        "files": files,
                        "description": (f.get("description") or "")[:1000],
                    })
                print(f"[compare] loaded {len(findings)} structured finding(s) "
                      f"from {sf_ns_name}", flush=True)
        except Exception as e:
            print(f"[compare] no structured findings ({type(e).__name__}); "
                  f"will parse consolidated.md", flush=True)
            findings = []

        if not findings:
            # Fallback: parse the rendered report.
            rep_ns = data_store.use_namespace(reports_namespace)
            md = None
            try:
                md = rep_ns.get(consolidated_key)
            except Exception:
                md = None
            if not md:
                try:
                    for k in rep_ns.list_keys():
                        if k.endswith(consolidated_key):
                            md = rep_ns.get(k)
                            break
                except Exception:
                    pass
            if not md:
                return _err(f"no structured findings at {sf_ns_name} and could "
                            f"not find {consolidated_key} in {reports_namespace}; "
                            f"nothing to compare")
            findings = _parse_findings(md, re)
        if not findings:
            return {"outputText": json.dumps({
                "repo": repo, "sha": sha,
                "summary": {"findings": 0, "tracked": 0, "addressed": 0,
                            "unaddressed": 0},
                "note": "no FINDING blocks parsed from consolidated.md",
                "annotations": [],
            })}

        # ----- Stage 1: deterministic pre-filter -----
        def _norm_path(p):
            return (p or "").strip().strip("`").lstrip("/").lower()

        def _basename(p):
            p = _norm_path(p)
            return p.rsplit("/", 1)[-1] if p else ""

        def _tokens(text):
            return set(re.findall(r"[a-z0-9]{4,}", (text or "").lower()))

        STOP = {"the","and","via","with","from","into","that","this","when",
                "where","which","could","should","using","unsafe","missing",
                "issue","finding","security","vulnerability"}

        candidates_by_finding = {}
        for fnd in findings:
            f_files = [_norm_path(x) for x in fnd["files"] if x]
            f_basenames = {_basename(x) for x in f_files if x}
            f_cwe = (fnd["cwe"] or "").upper().replace(" ", "")
            f_kw = _tokens(fnd["title"]) - STOP

            scored = []
            for item in issues + prs:
                score = 0
                reasons = []
                # file-path overlap (PRs carry changed_files; strongest)
                changed = [_norm_path(x) for x in item.get("changed_files", [])]
                if changed and f_files:
                    overlap = set(changed) & set(f_files)
                    base_overlap = {_basename(x) for x in changed} & f_basenames
                    if overlap:
                        score += 5 * len(overlap); reasons.append("path-exact")
                    elif base_overlap:
                        score += 2 * len(base_overlap); reasons.append("path-basename")
                # CWE in title/body
                hay = f"{item.get('title','')} {item.get('body','')}".upper().replace(" ", "")
                if f_cwe and f_cwe in hay:
                    score += 3; reasons.append("cwe")
                # keyword overlap in title
                it_kw = _tokens(item.get("title", "")) - STOP
                kw_overlap = f_kw & it_kw
                if len(kw_overlap) >= 2:
                    score += len(kw_overlap); reasons.append("keywords")
                if score > 0:
                    scored.append((score, item, reasons))

            scored.sort(key=lambda t: t[0], reverse=True)
            top = scored[:max_candidates]
            if top:
                candidates_by_finding[fnd["id"]] = (fnd, top)

        # ----- Stage 2: LLM adjudication per finding with candidates -----
        annotations = []
        tracked = addressed = fixed = rejected = 0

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
        # ASVS_MEMORY=true copies what a run learns into Governor memory as
        # well as the data store, which stays the source of truth. Unset or
        # false, nothing below runs. `memory` is a Governor global: an older
        # Governor has none, and memory.enabled is false where it is off.
        _MEMORY_FLAG = (os.environ.get("ASVS_MEMORY") or "").strip().lower() in (
            "1", "true", "yes", "on")
        _memory_seen = {}

        def _memory():
            if not _MEMORY_FLAG:
                return None
            mem = globals().get("memory")
            if mem is None or not getattr(mem, "enabled", False):
                print("[memory] ASVS_MEMORY is on but this gofannon has no "
                      "memory (MEMORY_ENABLED); not copying", flush=True)
                return None
            return mem

        async def _remember(origin, summary, body, kind="fact", source=None,
                            title=None, model=None, replace=False):
            """Copy one learned item to memory; return its id, or None.

            replace: supersede the newest entry with this origin (one current
            profile, one domain map); an unchanged body writes nothing.
            Otherwise skip an item whose summary the origin already has.
            Never raises: memory is a copy, and must not cost a run."""
            mem = _memory()
            if mem is None:
                return None
            summary = " ".join(str(summary).split())[:300]
            try:
                if origin not in _memory_seen:
                    _memory_seen[origin] = await mem.search(None, origin=origin, limit=200)
                prior = _memory_seen[origin]
                old = None
                if replace and prior:
                    old = prior[0]["id"]
                    current = await mem.get(old)
                    if current and current.get("body") == body:
                        return None
                elif any(p.get("summary") == summary for p in prior):
                    return None
                eid = await mem.write(summary=summary, body=body, type=kind,
                                      source=list(source or []), title=title,
                                      origin=origin, supersedes=old, model=model)
                _memory_seen[origin] = [{"id": eid, "summary": summary}] + (
                    [] if replace else prior)
                return eid
            except Exception as e:
                print(f"[memory] WARN: could not copy {origin!r} to memory "
                      f"({type(e).__name__}: {e})", flush=True)
                return None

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

        AGENT_NAME = "asvs_compare_open_issues_prs"
        _resolved, _extras = _load_tiers(
            ("MEDIUM",),
            ("ASVS_COMPARE_MAX_TOKENS", "ASVS_COMPARE_TIMEOUT"),
        )
        tier = _make_tier(_resolved)

        # One call site: MEDIUM tier, but the match verdict is a tiny JSON
        # payload, so the output ceiling is far below the tier default.
        # Reasoning off by default. The verdict is a few lines of JSON, and
        # with MEDIUM's reasoning on at ASVS_COMPARE_MAX_TOKENS=4096 the
        # thinking used up the budget: on one run 13 of
        # these calls came back empty or cut off and one more unparseable,
        # so those findings were never matched against the open PRs.
        # ASVS_COMPARE_REASONING sets it; "tier" keeps MEDIUM's own setting.
        _cmp_reasoning = (os.environ.get("ASVS_COMPARE_REASONING") or "none").strip().lower()
        _cmp_over = {} if _cmp_reasoning == "tier" else {"reasoning_effort": _cmp_reasoning}
        MATCH = tier("MEDIUM",
                     max_tokens=int(_extras["ASVS_COMPARE_MAX_TOKENS"]),
                     timeout=int(_extras["ASVS_COMPARE_TIMEOUT"]), **_cmp_over)

        # ----- Earlier findings and this run's (scans that remember) -----
        # The match step: beside issues and PRs, each finding is compared
        # with this repo's findings from earlier scans (with the disposition
        # a person gave them, demoted ones included) and with the other
        # findings of this run. Same pre-filter, same strict model call:
        # a candidate finding is SAME only for the same weakness at the same
        # place. Earlier findings come from every memory domain this run
        # reads.
        audited = (params.get("audited") or repo).strip().strip("/")
        token = (params.get("token") or "").strip()
        _mem_read = globals().get("memory")
        _mem_read = _mem_read if (_mem_read is not None and getattr(_mem_read, "enabled", False)) else None
        priors = []
        if _mem_read is not None:
            try:
                _origins = sorted({f"asvs:finding:{audited}", f"asvs:finding:{repo}"}
                                  | {f"{o.strip()}:finding:{repo}"
                                     for o in (os.environ.get("ASVS_OTHER_FINDING_ORIGINS") or "").split(",") if o.strip()})
                priors = await _mem_read.search(None, domain="*", origins=_origins,
                                                include_inactive=True, limit=1000)
                # A superseded entry has a newer version in the list.
                priors = [h for h in priors if h.get("status") != "superseded"]
            except Exception as _me:
                print(f"[compare] WARN: could not read earlier findings from memory "
                      f"({type(_me).__name__}: {_me})", flush=True)
                priors = []
        print(f"[compare] {len(priors)} earlier finding(s) of {repo} in memory", flush=True)

        def _fcand_from_prior(h):
            ev = h.get("evidence") or {}
            f = ev.get("finding") or {}
            return {"type": "finding", "number": f.get("global_id") or h["id"],
                    "title": h.get("title") or h.get("summary") or "",
                    "body": h.get("summary") or "",
                    "changed_files": [f["file"]] if f.get("file") else [],
                    "cwe": f.get("cwe") or "", "prior": h, "repo": repo}

        def _fcand_from_run(x):
            return {"type": "finding", "number": x["id"], "title": x["title"],
                    "body": x.get("description") or "", "changed_files": list(x["files"]),
                    "cwe": x.get("cwe") or "", "same_run": x["id"], "repo": repo}

        # Several scans of the same code each write an entry for the same
        # finding when nothing matched it at the time, so memory can hold an
        # undecided copy beside the one a person decided. Only three earlier
        # candidates reach the model per finding, and an undecided copy that
        # scored the same could push the decided one out: the match then came
        # back "found by an earlier scan, not decided yet" for a finding that
        # was decided. One candidate per (title, file), the decided copy first,
        # then the newest.
        def _prior_key(h):
            _f = ((h.get("evidence") or {}).get("finding") or {})
            return (" ".join(str(h.get("title") or h.get("summary") or "").lower().split()),
                    (_f.get("file") or "").lower())

        _groups = {}
        for h in priors:
            _groups.setdefault(_prior_key(h), []).append(h)
        _cand_priors = []
        for _g in _groups.values():
            _g.sort(key=lambda h: str(h.get("created") or ""), reverse=True)   # newest first
            _g.sort(key=lambda h: 0 if h.get("disposition") else 1)            # stable: decided first
            _cand_priors.append(_g[0])
        if len(_cand_priors) < len(priors):
            print(f"[compare] {len(priors) - len(_cand_priors)} earlier finding(s) are copies of "
                  f"another; matching against {len(_cand_priors)}", flush=True)
        _fcands_all = [_fcand_from_prior(h) for h in _cand_priors]
        _run_cands = [_fcand_from_run(x) for x in findings]
        for fnd in findings:
            f_files = [_norm_path(x) for x in fnd["files"] if x]
            f_basenames = {_basename(x) for x in f_files if x}
            f_cwe = (fnd["cwe"] or "").upper().replace(" ", "")
            f_kw = _tokens(fnd["title"]) - STOP
            scored = []
            for item in _fcands_all + [c for c in _run_cands if c["same_run"] != fnd["id"]]:
                score, reasons = 0, []
                changed = [_norm_path(x) for x in item.get("changed_files", [])]
                if changed and f_files:
                    if set(changed) & set(f_files):
                        score += 5; reasons.append("path-exact")
                    elif {_basename(x) for x in changed} & f_basenames:
                        score += 2; reasons.append("path-basename")
                if f_cwe and f_cwe == (item.get("cwe") or "").upper().replace(" ", ""):
                    score += 3; reasons.append("cwe")
                kw = f_kw & (_tokens(item.get("title", "")) - STOP)
                if len(kw) >= 2:
                    score += len(kw); reasons.append("keywords")
                # A finding candidate needs more than a shared weakness class.
                if score >= 4:
                    scored.append((score, item, reasons))
            # On a tie, a candidate a person decided goes first.
            scored.sort(key=lambda t: (t[0], 1 if (t[1].get("prior") or {}).get("disposition") else 0),
                        reverse=True)
            if scored:
                _fnd, _top = candidates_by_finding.get(fnd["id"], (fnd, []))
                candidates_by_finding[fnd["id"]] = (_fnd, _top + scored[:3])

        # Entries written before the finding's number and commit went into
        # its evidence carry them only in the body ("- Finding: FINDING-NNN",
        # "- Repository: owner/repo @ sha"). Read the body of a matched one.
        _details_cache = {}

        async def _prior_details(entry_id):
            if entry_id in _details_cache:
                return _details_cache[entry_id]
            out = {}
            try:
                _e = await _mem_read.get(entry_id) if _mem_read is not None else None
                _b = (_e or {}).get("body") or ""
                _m = re.search(r"(?m)^- Finding:\s*(FINDING-\d+)", _b)
                if _m:
                    out["finding"] = _m.group(1)
                _m = re.search(r"(?m)^- Repository:\s*\S+\s*@\s*([0-9a-f]{7,40})", _b)
                if _m:
                    out["commit"] = _m.group(1)
                if "commit" not in out:
                    # Its source links are blob URLs pinned to the commit.
                    for _s in ((_e or {}).get("frontmatter") or {}).get("source") or []:
                        _m = re.search(r"/blob/([0-9a-f]{7,40})/", str(_s))
                        if _m:
                            out["commit"] = _m.group(1)
                            break
            except Exception as _de:
                print(f"[compare] could not read {entry_id} ({type(_de).__name__})", flush=True)
            _details_cache[entry_id] = out
            return out

        for fid, (fnd, top) in candidates_by_finding.items():
            cand_lines = []
            for i, (score, item, reasons) in enumerate(top):
                kind = item["type"].upper()
                if item["type"] == "finding":
                    _p = item.get("prior")
                    if _p is not None:
                        _d = _p.get("decision") or {}
                        _what = (f"from an earlier scan, decided by a person as "
                                 f"{_d.get('kind') or _p.get('disposition')}: "
                                 f"{' '.join(str(_d.get('why') or '').split())[:200]}"
                                 if _p.get("disposition") else "from an earlier scan, not decided yet")
                    else:
                        _what = "another finding of this same scan"
                    cand_lines.append(
                        f"[{i}] FINDING {item['number']} ({_what}): {item.get('title','')}\n"
                        f"    files: {', '.join(item.get('changed_files') or []) or '(n/a)'}  "
                        f"CWE: {item.get('cwe') or 'n/a'}\n"
                        f"    summary: {(item.get('body') or '')[:400]}")
                    continue
                cf = item.get("changed_files", [])
                cf_str = (", ".join(cf[:8]) + (" ..." if len(cf) > 8 else "")) if cf else "(n/a)"
                # State and tracker are part of the judgement now: a closed
                # issue can still describe the same problem, and a candidate
                # from a dependency's tracker is still a legitimate match.
                _state = item.get("state") or "open"
                _reason = (item.get("state_reason") or "").upper()
                _state_str = _state if _state == "open" else (
                    f"closed ({'not planned' if _reason == 'NOT_PLANNED' else 'completed'}"
                    f"{', ' + (item.get('closed_at') or '')[:10] if item.get('closed_at') else ''})")
                cand_lines.append(
                    f"[{i}] {kind} #{item['number']} in {item.get('repo') or repo} "
                    f"[{_state_str}]: {item.get('title','')}\n"
                    f"    labels: {', '.join(item.get('labels') or []) or '(none)'}\n"
                    f"    changed_files: {cf_str}\n"
                    f"    body: {(item.get('body') or '')[:500]}"
                )
            prompt = (
                "You are triaging whether an existing GitHub issue or pull "
                "request already covers a security audit finding. Candidates "
                "may be open or closed, and may belong to the audited "
                "repository or to a dependency whose code was audited "
                "alongside it; each is labelled with its repository and "
                "state.\n\n"
                f"FINDING {fnd['id']}: {fnd['title']}\n"
                f"Severity: {fnd['severity']}  CWE: {fnd['cwe'] or 'n/a'}\n"
                f"Files: {', '.join(fnd['files']) or 'n/a'}\n"
                f"Description: {fnd['description'][:800]}\n\n"
                "CANDIDATES:\n" + "\n\n".join(cand_lines) + "\n\n"
                "For each candidate decide its relationship to the finding:\n"
                "- TRACKS: an issue describing this same problem. Judge the "
                "SUBJECT only -- whether the issue is open or closed does not "
                "change whether it describes this finding, and a closed one "
                "that does is still TRACKS (the report handles the two "
                "closure reasons separately).\n"
                "- ADDRESSES: a PR whose changes plausibly fix this finding "
                "(in flight — not proof of resolution)\n"
                "- RELATED: same area/file but does NOT cover this finding\n"
                "- SAME: (FINDING candidates only) the same weakness at the "
                "same place, so one fix resolves both\n"
                "- UNRELATED\n\n"
                "Be strict: same file or same CWE is NOT enough for TRACKS/"
                "ADDRESSES — the candidate must concern the same specific "
                "weakness. Return ONLY JSON: "
                '{"verdicts":[{"index":N,"relation":"TRACKS|ADDRESSES|SAME|RELATED|'
                'UNRELATED","confidence":"high|medium|low","why":"<=20 words"}]}'
            )
            messages = [{"role": "user", "content": prompt}]
            verdicts = []
            try:
                raw, _ = await call_llm(
                    provider=MATCH["provider"], model=MATCH["model"],
                    messages=messages, parameters=MATCH["params"],
                    timeout=MATCH["timeout"], **_stream_kw(MATCH))
                m = re.search(r"\{[\s\S]*\}", raw or "")
                if m:
                    verdicts = json.loads(m.group()).get("verdicts", [])
            except Exception as e:
                print(f"[compare] adjudication failed for {fid}: "
                      f"{type(e).__name__}: {e}", flush=True)
                verdicts = []

            tracked_by, addressed_by, related = [], [], []
            fixed_by, rejected_by = [], []
            same_as, prior_matches = [], []
            for v in verdicts:
                idx = v.get("index")
                if not isinstance(idx, int) or idx < 0 or idx >= len(top):
                    continue
                item = top[idx][1]
                rel = (v.get("relation") or "").upper()
                if item["type"] == "finding":
                    if rel != "SAME":
                        continue
                    _ref = {"number": item["number"], "type": "finding", "title": item.get("title"),
                            "confidence": v.get("confidence"), "why": v.get("why")}
                    if item.get("same_run"):
                        same_as.append(_ref)
                    else:
                        _p = item["prior"]
                        _pf = ((_p.get("evidence") or {}).get("finding") or {})
                        _num, _commit = _pf.get("global_id"), _pf.get("commit")
                        if not _num or not _commit:
                            _d = await _prior_details(_p["id"])
                            _num, _commit = _num or _d.get("finding"), _commit or _d.get("commit")
                        # "FINDING-011 @ bc814c4": a number alone is ambiguous,
                        # since every scan numbers from 001.
                        _ref["number"] = (f"{_num} @ {_commit[:7]}" if _num and _commit
                                          else _num or f"{_p['id']} ({str(_p.get('title') or '')[:60]})")
                        _ref.update(entry=_p["id"], disposition=_p.get("disposition"),
                                    decision=_p.get("decision"), commit=_commit,
                                    file=_pf.get("file"))
                        prior_matches.append(_ref)
                    continue
                ref = {"number": item["number"], "type": item["type"],
                       "title": item.get("title"), "url": item.get("url"),
                       "confidence": v.get("confidence"), "why": v.get("why")}
                # A closed issue says something different from an open one,
                # and the two closures say opposite things:
                #   not planned -> the team rejected this; a matching finding
                #                  is probably one they have already dismissed
                #   completed   -> it was fixed; the finding is stale or a
                #                  regression, depending on when it closed
                ref["repo"] = item.get("repo")
                ref["state"] = item.get("state") or "open"
                ref["state_reason"] = item.get("state_reason") or ""
                ref["closed_at"] = item.get("closed_at") or ""
                _closed = ref["state"] == "closed"
                if rel in ("TRACKS", "ADDRESSES") and _closed:
                    if ref["state_reason"].upper() == "NOT_PLANNED":
                        rejected_by.append(ref)
                    else:
                        fixed_by.append(ref)
                elif rel == "TRACKS":
                    tracked_by.append(ref)
                elif rel == "ADDRESSES":
                    addressed_by.append(ref)
                elif rel == "RELATED":
                    related.append(ref)

            if tracked_by:
                tracked += 1
            if addressed_by:
                addressed += 1
            if fixed_by:
                fixed += 1
            if rejected_by:
                rejected += 1
            annotations.append({
                "finding_id": fnd["id"], "title": fnd["title"],
                "severity": fnd["severity"],
                "tracked_by": tracked_by, "addressed_by": addressed_by,
                "fixed_by": fixed_by, "rejected_by": rejected_by,
                "related": related, "same_as": same_as, "prior": prior_matches,
            })

        # findings with no candidates at all are unaddressed
        annotated_ids = {a["finding_id"] for a in annotations}
        for fnd in findings:
            if fnd["id"] not in annotated_ids:
                annotations.append({
                    "finding_id": fnd["id"], "title": fnd["title"],
                    "severity": fnd["severity"],
                    "tracked_by": [], "addressed_by": [], "related": [],
                    "fixed_by": [], "rejected_by": [], "same_as": [], "prior": [],
                })

        # A finding matched only to a closed issue is not "unaddressed" --
        # it is answered, just not by anything still open.
        unaddressed = sum(1 for a in annotations
                          if not a["tracked_by"] and not a["addressed_by"]
                          and not a["fixed_by"] and not a["rejected_by"])

        # Same check as asvs_consolidate makes for issues.md, from the same
        # synthesised profile: a cross-reference that ends every unmatched
        # finding with "candidate for filing" is advice to breach the policy
        # for a project that takes reports privately.
        _private_policy = ""
        _PRIVATE_MARKERS = (
            "do not open public", "not open a public", "no public github issue",
            "report privately", "reported privately", "privately to security@",
            "private reporting", "private vulnerability report",
            "security@apache.org", "do not file a public",
        )
        try:
            _prof = data_store.use_namespace(f"security_profile:{repo}").get("profile.md")
            _prof_txt = _prof if isinstance(_prof, str) else ""
            _low = _prof_txt.lower()
            for _mk in _PRIVATE_MARKERS:
                _i = _low.find(_mk)
                if _i >= 0:
                    _s = _prof_txt.rfind("\n", 0, _i) + 1
                    _e = _prof_txt.find("\n", _i)
                    _private_policy = _prof_txt[_s:_e if _e > 0 else len(_prof_txt)].strip(" -*\t")
                    break
        except Exception as _e:
            print(f"[compare] could not read the security profile for the "
                  f"disclosure policy ({type(_e).__name__})", flush=True)
        if _private_policy:
            print(f"[compare] {repo} requires private reporting; the "
                  f"cross-reference will say so", flush=True)

        # ----- Same-run duplicates, earlier decisions, evidence -----------
        def _fnum(fid):
            m = re.search(r"(\d+)", str(fid))
            return int(m.group(1)) if m else 0

        # One finding of a pair is the duplicate: the later one, whichever
        # side the model said SAME from.
        _ids = {a["finding_id"] for a in annotations}
        _pairs = {}
        for a in annotations:
            for r in a.get("same_as") or []:
                if r["number"] in _ids and r["number"] != a["finding_id"]:
                    lo, hi = sorted([a["finding_id"], r["number"]], key=_fnum)
                    _pairs.setdefault((lo, hi), r)
        for a in annotations:
            a["same_as"] = [{"number": lo, "confidence": r.get("confidence"), "why": r.get("why")}
                            for (lo, hi), r in sorted(_pairs.items()) if hi == a["finding_id"]]

        # An earlier decision applies itself only when it is safe to: a
        # high-confidence match, not High or Critical, and none of the files
        # it names changed since the commit it was made at (one GitHub
        # compare per earlier commit). Anything else is a suggestion.
        _changed_cache = {}

        async def _changed_since(old):
            if old in _changed_cache:
                return _changed_cache[old]
            out = None
            if token and old and old != sha:
                try:
                    import httpx as _httpx
                    async with _httpx.AsyncClient(timeout=30.0) as _hc:
                        _r = await _hc.get(f"https://api.github.com/repos/{repo}/compare/{old}...{sha}",
                                           headers={"Authorization": f"Bearer {token}",
                                                    "Accept": "application/vnd.github+json"})
                    if _r.status_code == 200:
                        out = [f.get("filename") or "" for f in (_r.json().get("files") or [])]
                    else:
                        print(f"[compare] could not compare {old}...{sha}: HTTP {_r.status_code}",
                              flush=True)
                except Exception as _ce:
                    print(f"[compare] could not compare {old}...{sha} ({type(_ce).__name__})",
                          flush=True)
            elif old and old == sha:
                out = []
            _changed_cache[old] = out
            return out

        for a in annotations:
            a["previously_decided"] = None
            decided = [r for r in a.get("prior") or [] if r.get("disposition")]
            if not decided:
                continue
            best = sorted(decided, key=lambda r: {"high": 0, "medium": 1}.get(r.get("confidence"), 2))[0]
            changed = await _changed_since(best.get("commit"))
            code_changed = None if changed is None else bool(best.get("file")) and any(
                c == best["file"] or c.endswith("/" + best["file"]) or best["file"].endswith("/" + c)
                for c in changed)
            why_not = None
            if best.get("confidence") != "high":
                why_not = "the match is not high confidence"
            elif str(a.get("severity") or "").lower() in ("high", "critical"):
                why_not = f"{a['severity']} findings are never decided automatically"
            elif code_changed is None:
                why_not = "could not check whether the code changed since"
            elif code_changed:
                why_not = "decided at an older commit, and the code has changed"
            a["previously_decided"] = {**best, "applied": why_not is None, "why_not": why_not,
                                       "code_changed": code_changed}

        def _ref_label(r):
            _r = r.get("repo")
            return f"{_r}#{r['number']}" if _r and _r != repo else f"#{r['number']}"

        for a in annotations:
            matches = []
            for kind, rel in (("tracked_by", "tracks"), ("addressed_by", "addresses"),
                              ("fixed_by", "fixed"), ("rejected_by", "declined")):
                for r in a.get(kind) or []:
                    matches.append({"relation": rel, "ref": _ref_label(r), "title": r.get("title"),
                                    "url": r.get("url"), "confidence": r.get("confidence"),
                                    "why": r.get("why")})
            for r in a.get("same_as") or []:
                matches.append({"relation": "same_finding", "ref": r["number"],
                                "confidence": r.get("confidence"), "why": r.get("why")})
            for r in a.get("prior") or []:
                matches.append({"relation": "decided_before" if r.get("disposition") else "seen_before",
                                "ref": r["number"], "entry": r.get("entry"),
                                "decision": r.get("decision"), "confidence": r.get("confidence"),
                                "why": r.get("why"), "title": r.get("title")})
            sugg = None
            pd = a.get("previously_decided")
            if pd and not pd["applied"]:
                _d = pd.get("decision") or {}
                sugg = {"kind": pd.get("disposition"), "confidence": pd.get("confidence"),
                        "why": f"Decided before ({pd['why_not']}): {_d.get('why') or ''}".strip()}
                if _d.get("duplicate_of"):
                    sugg["duplicate_of"] = _d["duplicate_of"]
            elif a.get("same_as"):
                sugg = {"kind": "duplicate", "duplicate_of": a["same_as"][0]["number"],
                        "confidence": a["same_as"][0].get("confidence"),
                        "why": f"Same as {a['same_as'][0]['number']} in this run: "
                               f"{a['same_as'][0].get('why') or ''}".strip()}
            elif a.get("rejected_by"):
                r = a["rejected_by"][0]
                sugg = {"kind": "by_design", "confidence": r.get("confidence"),
                        "why": f"Declined in {_ref_label(r)}.",
                        "guidance": (f"{a['title']}: the project considered this and declined it "
                                     f"in {_ref_label(r)} (\"{r.get('title') or ''}\"). "
                                     f"Don't report it.")}
            elif a.get("tracked_by"):
                sugg = {"kind": "valid", "confidence": a["tracked_by"][0].get("confidence"),
                        "why": f"Already reported in {_ref_label(a['tracked_by'][0])}."}
            elif a.get("addressed_by"):
                sugg = {"kind": "valid", "confidence": a["addressed_by"][0].get("confidence"),
                        "why": f"A fix is in flight in PR {_ref_label(a['addressed_by'][0])}."}
            full = full_by_id.get(a["finding_id"]) or {}
            _f0 = next(iter([x for x in (full.get("affected_files") or [])]), None)
            _file = (_f0.get("file") if isinstance(_f0, dict) else str(_f0 or "")) or ""
            _file = re.sub(r"[:\s(].*$", "", _file).strip().strip("`")
            a["evidence"] = {
                "finding": {"global_id": a["finding_id"], "severity": a.get("severity"),
                            "file": _file or None, "commit": sha,
                            "cwe": (full.get("cwe") if full.get("cwe") not in (None, "null") else None)},
                "matches": matches,
            }
            if sugg:
                a["evidence"]["suggested"] = sugg

        # ----- Memory (ASVS_MEMORY): findings, "seen again", proposals ----
        # This step writes the findings now, not consolidation, because it
        # knows which are new. A finding that matches an earlier one (the
        # same weakness, high confidence) is not written again: the earlier
        # entry gets "seen again" instead. A finding that matches an issue
        # the project closed as not planned proposes guidance, which waits
        # in triage for a person.
        if _memory() and params.get("memory", True) is False:
            print("[memory] the orchestrator marked this run broken: nothing written to memory", flush=True)
        if _memory() and params.get("memory", True) is not False:
            _mem = _memory()
            _written = _seen = _proposed = 0
            _prior_by_id = {h["id"]: h for h in priors}
            try:
                _existing = await _mem.search(None, include_inactive=True, limit=1000,
                                              origins=[f"proposal:guidance:{repo}",
                                                       f"guidance:{repo}",
                                                       f"guidance:asvs:{repo}"])
                _known_summaries = {h.get("summary") for h in _existing}
            except Exception:
                _known_summaries = set()
            for a in annotations:
                again = None
                pd = a.get("previously_decided")
                if pd and pd["applied"]:
                    again = pd.get("entry")
                else:
                    _undecided = [r for r in a.get("prior") or []
                                  if not r.get("disposition") and r.get("confidence") == "high"]
                    if _undecided:
                        again = _undecided[0].get("entry")
                if again and again in _prior_by_id:
                    _old = _prior_by_id[again]
                    _ev = dict(_old.get("evidence") or {})
                    _ev["seen_again"] = (_ev.get("seen_again") or [])[-19:] + [
                        {"commit": sha, "finding_id": a["finding_id"]}]
                    try:
                        await _mem.annotate(again, _ev)
                        a["memory_id"] = again
                        a["seen_again"] = True
                        _seen += 1
                        continue
                    except Exception as _me:
                        # Not writable here (another domain): write it anew.
                        print(f"[memory] could not mark {again} seen again "
                              f"({type(_me).__name__}); writing the finding", flush=True)
                if str(a.get("severity") or "").lower().startswith("info"):
                    continue
                full = full_by_id.get(a["finding_id"]) or {}
                _src = []
                for af in (full.get("affected_files") or [])[:10]:
                    _file = af.get("file") if isinstance(af, dict) else str(af)
                    _line = af.get("line") if isinstance(af, dict) else ""
                    if _file:
                        _src.append(f"https://github.com/{repo}/blob/{sha}/{_file}"
                                    + (f"#L{_line}" if _line else ""))
                _body = [f"# {a['title']}", "",
                         f"- Finding: {a['finding_id']}",
                         f"- Severity: {a.get('severity')}",
                         f"- CWE: {full.get('cwe') or 'none'}",
                         f"- ASVS: {', '.join(map(str, full.get('asvs_sections') or [])) or 'none'}",
                         f"- Repository: {audited} @ {sha}",
                         f"- Report: {reports_namespace}", "",
                         str(full.get("description") or "").strip()]
                if full.get("recommended_remediation"):
                    _body += ["", "## Remediation", "", str(full["recommended_remediation"]).strip()]
                try:
                    eid = await _mem.write(
                        summary=" ".join(f"{a.get('severity')} in {audited}: {a['title']}".split())[:300],
                        body="\n".join(_body) + "\n", type="fact", title=a["title"],
                        source=_src, origin=f"asvs:finding:{audited}", model=MATCH["model"])
                    await _mem.annotate(eid, a["evidence"])
                    a["memory_id"] = eid
                    _written += 1
                except Exception as _me:
                    print(f"[memory] WARN: could not write {a['finding_id']} ({type(_me).__name__}: {_me})",
                          flush=True)
                for r in a.get("rejected_by") or []:
                    _sum = " ".join(f"{repo} declined: {a['title']} ({_ref_label(r)} closed as not planned)".split())[:300]
                    if _sum in _known_summaries:
                        continue
                    try:
                        pid = await _mem.write(
                            summary=_sum, type="decision", title=f"Declined: {a['title']}",
                            body=(a["evidence"].get("suggested") or {}).get("guidance")
                                 or f"The project declined this in {_ref_label(r)}. Don't report it.",
                            source=[u for u in [r.get("url"), a.get("memory_id")] if u],
                            origin=f"proposal:guidance:{repo}", model=MATCH["model"])
                        a.setdefault("proposals", []).append(pid)
                        _known_summaries.add(_sum)
                        _proposed += 1
                    except Exception as _me:
                        print(f"[memory] WARN: could not propose guidance ({_me})", flush=True)
            print(f"[memory] {_written} new finding(s) written, {_seen} seen again, "
                  f"{_proposed} guidance proposal(s)", flush=True)

        annotations.sort(key=lambda a: a["finding_id"])
        report_md = _render_md(repo, sha, findings, annotations,
                               n_issues=len(_open_issues), n_prs=len(prs),
                               n_tracked=tracked, n_addressed=addressed,
                               n_unaddressed=unaddressed,
                               n_closed=len(_closed_issues), n_fixed=fixed,
                               n_rejected=rejected, repos=[r for r, _ in _repo_shas],
                               private_policy=_private_policy)

        print(f"[compare] {len(findings)} findings: {tracked} tracked by open "
              f"issue, {addressed} addressed by open PR, {fixed} matched a "
              f"closed-as-completed issue, {rejected} matched a "
              f"closed-as-not-planned issue, {unaddressed} unaddressed "
              f"(vs {len(_open_issues)} open / {len(_closed_issues)} closed "
              f"issues, {len(prs)} PRs @ {sha})", flush=True)

        return {"outputText": json.dumps({
            "repo": repo, "sha": sha,
            "snapshot": _snap_names[0] if _snap_names else "",
            "snapshots": _snap_names,
            "summary": {"findings": len(findings), "tracked": tracked,
                        "addressed": addressed, "unaddressed": unaddressed,
                        "fixed": fixed, "rejected": rejected,
                        "open_issues": len(_open_issues),
                        "closed_issues": len(_closed_issues),
                        "open_prs": len(prs)},
            "annotations": annotations,
            "report_md": report_md,
        }, indent=2)}

    except Exception as e:
        import json as _json
        return {"outputText": _json.dumps({
            "error": f"{type(e).__name__}: {str(e) or '(no message)'}"})}
