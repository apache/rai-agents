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

# asvs_propose_patches
#
# Runs after consolidation and the issue/PR cross-reference. For every
# surviving finding it proposes a patch against the audited source at the
# pinned commit, has an independent model review it, and publishes the result
# as sibling files of consolidated.md -- one FINDING-NNN.patch per finding --
# with every finding in consolidated.md, issues.md and
# issues_cross_reference.md linking to its patch.
#
# Pipeline position: orchestrator Step 4.5, after asvs_compare_open_issues_prs,
# before metadata.yml. Best-effort: if this agent fails, the orchestrator
# publishes the cross-reference itself and the run is otherwise unaffected.
#
# HOW A PATCH IS MADE
#
#   1. Locate. Each finding's affected_files are resolved against the source
#      namespace (exact, unique tail, unique basename -- the same rules as
#      asvs_bundle's file selection). A finding whose paths resolve to nothing
#      is UNLOCATED: no patch, and a low-confidence signal for the finding.
#
#   2. Draft. The drafting model sees the finding and the real files (whole
#      when they fit, otherwise excerpts around the reported lines and the
#      quoted code). It may ask once for up to ASVS_PATCH_MAX_EXTRA_FILES more
#      files -- the call chain often runs through code the finding never named.
#      It answers with a verdict:
#         PATCH                    -- with edit blocks
#         NO_PATCH_FALSE_POSITIVE  -- the code does not have this defect
#         NO_PATCH_NEEDS_DESIGN    -- real, but not a local change
#
#   3. Apply. The model writes SEARCH/REPLACE edits, never diffs: models write
#      hunk headers badly, and an edit either matches the file exactly once or
#      it does not. Edits are applied here, in Python, to the original text;
#      on failure the error goes back to the model (ASVS_PATCH_ATTEMPTS). The
#      unified diff is then generated with difflib, so it is correct by
#      construction. Python, JSON, YAML and TOML are parse-checked; a patch
#      that breaks a file that parsed before is an apply failure.
#
#   4. Review. A separate call -- ASVS_PATCH_REVIEW_TIER, ideally a different
#      model so the work is not grading itself -- sees only the finding, the
#      diff and the original code around it, and returns ACCEPT / CONCERNS /
#      REJECT plus whether it thinks the finding is real at all. A REJECT goes
#      back to the drafter once (ASVS_PATCH_REVISIONS) with the objections.
#
# A finding the drafter calls a false positive, or one the reviewer says is not
# real, has its _cvss_annotations.md record moved to CNF:L / DEC:Track with the
# reason. Writing the fix forces a concrete second look at the code, and "there
# is nothing to fix because line 212 already does it" is evidence.
#
# Nothing here opens a pull request. Every patch is PRV:L / VFY:U.
#
# PUBLISHING. One commit via the Git Data API (blobs inline in one tree), not
# one Contents-API commit per file: a run with 80 findings would otherwise make
# 80+ commits and race the branch HEAD the way per-section pushes used to.
# The commit carries the patches, _proposed_patches.md (the index), and the
# re-linked consolidated.md, issues.md, issues_cross_reference.md and
# _cvss_annotations.md. Everything is also stored in CouchDB under
# patches:{directory}.
#
# Inputs (inputText = JSON object):
#   repo                     (required) output repo, owner/repo
#   token                    (required) PAT for the output repo
#   directory                (required) report directory in the output repo
#   source_namespace         (required) files:{owner/repo[/path]}
#   reports_namespace        (required) namespace consolidate read from; the
#                                       structured findings live at
#                                       consolidated_findings:{this}
#   consolidation_namespace  (optional) where consolidate mirrors its final
#                                       outputs (final:consolidated.md, ...)
#   source_id                (optional) "owner/repo[/path] @ sha"
#   path_prefix              (optional) audited sub-path, so diff paths are
#                                       repo-root relative
#   cross_reference_md       (optional) the compare agent's report_md; linked
#                                       and committed here when given
#   compare_annotations      (optional) the compare agent's annotations list
#   extra_source_namespaces  (optional) files:{owner/repo[/path]} namespaces of
#                                       dependency code audited alongside (from
#                                       supplementalData); their files are
#                                       located and patched too, with diff
#                                       paths relative to that repository
#
# Env (fail-loud, like every other agent):
#   ASVS_PATCH_TIER, ASVS_PATCH_REVIEW_TIER        HEAVY | MEDIUM | LIGHT
#   ASVS_PATCH_MAX_TOKENS, ASVS_PATCH_TIMEOUT
#   ASVS_PATCH_REVIEW_MAX_TOKENS, ASVS_PATCH_REVIEW_TIMEOUT
#   ASVS_PATCH_CONCURRENCY                         findings in flight
# Optional:
#   ASVS_PATCH_ATTEMPTS (2)   drafts per finding until edits apply
#   ASVS_PATCH_REVISIONS (1)  re-drafts after a review REJECT
#   ASVS_PATCH_MAX_EXTRA_FILES (6)
#   ASVS_PATCH_SUBDIR ("")    "" = patches beside consolidated.md (siblings);
#                             e.g. "patches" to put them in a subdirectory

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx


async def run(input_dict, tools):
    mcpc = {url: RemoteMCPClient(remote_url=url) for url in tools.keys()}
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(connect=15.0, read=60.0, write=120.0, pool=60.0),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        transport=httpx.AsyncHTTPTransport(retries=3),
    )
    try:
        import json
        import os
        import re
        import ast
        import difflib
        import hashlib
        import posixpath
        import asyncio as _asyncio

        AGENT_NAME = "asvs_propose_patches"

        # =============================================================
        # TOKEN ACCOUNTING -- same correction as every other agent (see
        # asvs_audit for the measurements): litellm counts self-hosted models
        # with cl100k, which undercounts digit runs.
        # =============================================================
        _TOKEN_EXACT_PROVIDERS = set(
            p.strip().lower()
            for p in os.environ.get(
                "ASVS_TOKEN_EXACT_PROVIDERS",
                "anthropic,bedrock,bedrock-mythos,bedrock_mantle,openai,azure"
            ).split(",")
            if p.strip()
        )
        try:
            _TOKEN_SAFETY_FACTOR = max(1.0, float(
                os.environ.get("ASVS_TOKEN_SAFETY_FACTOR", "1.05")))
        except (TypeError, ValueError):
            _TOKEN_SAFETY_FACTOR = 1.05
        _DIGIT_RUN = re.compile(r"\d+")

        def _digit_split_cost(text):
            total = 0
            for _m in _DIGIT_RUN.finditer(text):
                _n = len(_m.group(0))
                total += _n - -(-_n // 3)
            return total

        def est_tokens(text, provider, model):
            _raw = count_tokens(text, provider, model)
            if str(provider or "").lower() in _TOKEN_EXACT_PROVIDERS:
                return _raw
            return int((_raw + _digit_split_cost(str(text))) * _safety_factor(provider))

        # INPUT BUDGET FROM THE PLATFORM. Governor knows, per llmao model,
        # the window the server really serves (served_window) and keeps a
        # margin for template tokens (token_margin), and gives back
        #   get_input_budget(provider, model, max_tokens) =
        #       served_window - max_tokens - token_margin
        # for the call about to be made. That is the true prompt ceiling: the
        # 0.80-of-window ceiling, the separate output reserve and the 1.05
        # safety factor were all guesses standing in for it.
        #
        # For providers Governor does not budget it returns the configured
        # window unchanged; we treat that as "no budget" and keep the old
        # window-fraction sizing. On an older Governor without the function
        # the same fallback applies.
        try:
            get_input_budget  # noqa: B018
            _HAS_INPUT_BUDGET = True
        except NameError:
            _HAS_INPUT_BUDGET = False
        _BUDGETED_PROVIDERS = set()

        def input_budget(cfg, max_tokens=None):
            """Prompt tokens this call may send, or None to use window fractions."""
            if not _HAS_INPUT_BUDGET:
                return None
            _mt = max_tokens
            if _mt is None:
                _mt = int((cfg.get("params") or {}).get("max_tokens") or 0) or None
            try:
                _b = int(get_input_budget(cfg["provider"], cfg["model"], max_tokens=_mt))
                _w = int(get_context_window(cfg["provider"], cfg["model"]))
            except Exception as _e:
                print(f"  WARN: get_input_budget({cfg.get('provider')}/{cfg.get('model')}) "
                      f"failed: {_e}; sizing by window", flush=True)
                return None
            if _b <= 0 or _b == _w:
                return None
            _BUDGETED_PROVIDERS.add(str(cfg["provider"]).lower())
            return _b

        def _safety_factor(provider):
            # Kept for budgeted providers too. Governor's 2,048-token margin is
            # fixed, but our count runs short of vLLM's in proportion to the
            # prompt: on 2026-12-08 a prompt we counted at 95,360 was 99,073
            # to the server (+3.9%) and overflowed the 131,072 window. The
            # factor scales with the prompt; the margin does not.
            return _TOKEN_SAFETY_FACTOR

        def est_msgs(messages, cfg):
            return est_tokens("\n\n".join(str(m.get("content") or "") for m in messages),
                              cfg["provider"], cfg["model"]) + 16 * len(messages)

        # =============================================================
        # Inputs
        # =============================================================
        try:
            params = json.loads(input_dict.get("inputText") or "{}")
        except Exception as e:
            return {"outputText": json.dumps({"error": f"inputText must be JSON: {e}"})}
        if not isinstance(params, dict):
            return {"outputText": json.dumps({"error": "inputText must be a JSON object"})}

        out_repo = (params.get("repo") or "").strip().strip("/")
        token = (params.get("token") or "").strip()
        directory = (params.get("directory") or "").strip().strip("/")
        source_namespace = (params.get("source_namespace") or "").strip()
        reports_namespace = (params.get("reports_namespace") or "").strip()
        consolidation_namespace = (params.get("consolidation_namespace") or "").strip()
        source_id = (params.get("source_id") or "").strip()
        path_prefix = (params.get("path_prefix") or "").strip().strip("/")
        xref_md = params.get("cross_reference_md") or ""
        compare_annotations = params.get("compare_annotations") or []
        extra_source_namespaces = [n.strip() for n in (params.get("extra_source_namespaces") or [])
                                   if isinstance(n, str) and n.strip().startswith("files:")
                                   and n.strip() != source_namespace]

        _missing_in = [k for k, v in (("repo", out_repo), ("token", token),
                                      ("directory", directory),
                                      ("source_namespace", source_namespace),
                                      ("reports_namespace", reports_namespace)) if not v]
        if _missing_in:
            return {"outputText": json.dumps({"error": f"missing input(s): {', '.join(_missing_in)}"})}

        # =============================================================
        # Tier configuration (env-driven; NO fallback defaults)
        # =============================================================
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
                cfg = resolved[name]
                params_ = {"max_tokens": cfg["max_tokens"]}
                if cfg["reasoning"].lower() not in _OMIT:
                    params_["reasoning_effort"] = cfg["reasoning"]
                if cfg["temperature"].lower() not in _OMIT:
                    params_["temperature"] = float(cfg["temperature"])
                timeout = cfg["timeout"]
                concurrency = cfg["concurrency"]
                for k, v in overrides.items():
                    if k == "timeout":
                        timeout = v
                    elif k == "concurrency":
                        concurrency = v
                    elif v is None:
                        params_.pop(k, None)
                    elif isinstance(v, str) and v.lower() in _OMIT:
                        params_.pop(k, None)
                    else:
                        params_[k] = v
                return {"provider": cfg["provider"], "model": cfg["model"],
                        "params": params_, "timeout": timeout, "stream": cfg["stream"],
                        "concurrency": concurrency}
            return tier

        _resolved, _extras = _load_tiers(
            ("HEAVY", "MEDIUM", "LIGHT"),
            ("ASVS_PATCH_TIER", "ASVS_PATCH_REVIEW_TIER",
             "ASVS_PATCH_MAX_TOKENS", "ASVS_PATCH_TIMEOUT",
             "ASVS_PATCH_REVIEW_MAX_TOKENS", "ASVS_PATCH_REVIEW_TIMEOUT",
             "ASVS_PATCH_CONCURRENCY"),
        )
        tier = _make_tier(_resolved)

        def _tier_name(var):
            v = (_extras[var] or "").strip().upper()
            if v not in ("HEAVY", "MEDIUM", "LIGHT"):
                raise ValueError(f"{var} must be HEAVY, MEDIUM or LIGHT (got {v!r})")
            return v

        AUTHOR = tier(_tier_name("ASVS_PATCH_TIER"),
                      max_tokens=int(_extras["ASVS_PATCH_MAX_TOKENS"]),
                      timeout=int(_extras["ASVS_PATCH_TIMEOUT"]))
        REVIEW = tier(_tier_name("ASVS_PATCH_REVIEW_TIER"),
                      max_tokens=int(_extras["ASVS_PATCH_REVIEW_MAX_TOKENS"]),
                      timeout=int(_extras["ASVS_PATCH_REVIEW_TIMEOUT"]))
        CONCURRENCY = max(1, int(_extras["ASVS_PATCH_CONCURRENCY"]))
        ATTEMPTS = max(1, int(os.environ.get("ASVS_PATCH_ATTEMPTS", "2")))
        REVISIONS = max(0, int(os.environ.get("ASVS_PATCH_REVISIONS", "1")))
        MAX_EXTRA_FILES = max(0, int(os.environ.get("ASVS_PATCH_MAX_EXTRA_FILES", "6")))
        SUBDIR = (os.environ.get("ASVS_PATCH_SUBDIR") or "").strip().strip("/")
        # Lowest severity that gets a drafted patch. Each draft is one or more
        # HEAVY calls with reasoning, at the end of the run when nothing else
        # is left to overlap with: 122 drafts took 33 minutes on one
        # run, most of them for Low findings. "low" (default)
        # drafts every finding that is not informational, as before.
        _SEV_ORDER = {"low": 1, "medium": 2, "moderate": 2, "high": 3, "important": 3,
                      "critical": 4}

        def _sev_rank(sev):
            return _SEV_ORDER.get(str(sev or "").strip().lower(), 1)
        MIN_SEVERITY = (os.environ.get("ASVS_PATCH_MIN_SEVERITY") or "low").strip().lower()
        MIN_SEVERITY_RANK = _SEV_ORDER.get(MIN_SEVERITY, 1)

        if (AUTHOR["provider"], AUTHOR["model"]) == (REVIEW["provider"], REVIEW["model"]):
            print(f"[patch] NOTE: drafting and review use the same model "
                  f"({AUTHOR['provider']}/{AUTHOR['model']}); the review is a fresh "
                  f"context but not an independent model", flush=True)

        def _input_budget(cfg):
            # Platform budget when Governor gives one (output and margin are
            # already out of it); otherwise the old window arithmetic.
            _b = input_budget(cfg)
            if _b:
                return max(8000, _b)
            ctx = get_context_window(cfg["provider"], cfg["model"])
            out = int((cfg["params"] or {}).get("max_tokens") or 0)
            return max(8000, int((ctx - out - 4096) * 0.9))

        AUTHOR_BUDGET = _input_budget(AUTHOR)
        REVIEW_BUDGET = _input_budget(REVIEW)
        print(f"[patch] draft {AUTHOR['provider']}/{AUTHOR['model']} (input budget "
              f"{AUTHOR_BUDGET:,}); review {REVIEW['provider']}/{REVIEW['model']} "
              f"(input budget {REVIEW_BUDGET:,}); concurrency {CONCURRENCY}", flush=True)

        # =============================================================
        # Findings, source, cross-reference annotations
        # =============================================================
        try:
            _raw_f = data_store.use_namespace(
                f"consolidated_findings:{reports_namespace}").get("findings")
            findings = json.loads(_raw_f) if isinstance(_raw_f, str) else (_raw_f or [])
        except Exception as e:
            return {"outputText": json.dumps({"error": f"could not read structured findings "
                                                       f"for {reports_namespace}: {e}"})}
        findings = [f for f in findings if isinstance(f, dict) and f.get("global_id")]
        if not findings:
            return {"outputText": json.dumps({"error": "no structured findings to patch"})}

        # The audited source, plus the dependency code the audit read beside
        # it (supplementalData). Findings in that code used to be marked
        # "reported files not found": all 19 such findings on
        # release-app 99599ab were outside the main repo's namespace, in
        # src/weblib/... and deploy/puppet/.... A key that exists in both
        # keeps the audited repo's file.
        def _ns_repo(ns):
            parts = ns[len("files:"):].split("/")
            return "/".join(parts[:2]), "/".join(parts[2:])

        _sources = []        # (namespace object, repo, diff prefix)
        _owner = {}          # key -> (index into _sources, key in that namespace)
        all_keys = []
        for _i, _ns_name in enumerate([source_namespace] + extra_source_namespaces):
            try:
                _ns_obj = data_store.use_namespace(_ns_name)
                _keys = list(_ns_obj.list_keys() or [])
            except Exception as e:
                if _i == 0:
                    raise
                print(f"[patch] WARN: could not read {_ns_name} ({type(e).__name__}: {e}); "
                      f"its files cannot be patched", flush=True)
                continue
            if _i == 0 and not _keys:
                return {"outputText": json.dumps({"error": f"source namespace {source_namespace} is empty"})}
            _repo_name, _sub = _ns_repo(_ns_name)
            _prefix = _sub if _i else path_prefix
            # Diff paths must be repo-root relative for `git apply`. When a
            # sub-path was audited, the namespace keys may or may not carry it.
            _dp = ""
            if _prefix and not any(k.startswith(_prefix + "/") for k in _keys):
                _dp = _prefix + "/"
            _sources.append((_ns_obj, _repo_name, _dp))
            for _k in _keys:
                if _k not in _owner:
                    _owner[_k] = (len(_sources) - 1, _k)
                    all_keys.append(_k)
            if _i:
                print(f"[patch] {len(_keys)} dependency file(s) from {_ns_name}", flush=True)
        _key_set = set(all_keys)
        _by_base = {}
        for _k in all_keys:
            _by_base.setdefault(_k.rsplit("/", 1)[-1], []).append(_k)
        _diff_prefix = _sources[0][2]

        _content_cache = {}

        def _load(paths):
            want = [p for p in paths if p not in _content_cache]
            by_src = {}
            for p in want:
                if p in _owner:
                    by_src.setdefault(_owner[p][0], []).append(p)
                else:
                    _content_cache[p] = None
            for si, ps in by_src.items():
                got = _sources[si][0].get_many([_owner[p][1] for p in ps]) or {}
                for p in ps:
                    v = got.get(_owner[p][1])
                    if v is not None and not isinstance(v, str):
                        v = json.dumps(v, default=str)
                    _content_cache[p] = v
            return {p: _content_cache.get(p) for p in paths if _content_cache.get(p) is not None}

        def _repo_of(p):
            """The repository a file belongs to, for the patch header."""
            return _sources[_owner[p][0]][1] if p in _owner else _sources[0][1]

        cmp_by_id = {a.get("finding_id"): a for a in compare_annotations
                     if isinstance(a, dict) and a.get("finding_id")}

        print(f"[patch] {len(findings)} finding(s); {len(all_keys)} source file(s) in "
              f"{source_namespace}; {len(cmp_by_id)} cross-reference annotation(s)", flush=True)

        # =============================================================
        # Path and location helpers
        # =============================================================
        def _sha(s):
            return hashlib.sha256((s or "").encode("utf-8", "replace")).hexdigest()[:16]

        def _resolve(p):
            p = str(p or "").strip().strip("`").strip()
            while p.startswith("./"):
                p = p[2:]
            p = p.lstrip("/")
            if not p:
                return None
            if p in _key_set:
                return p
            if path_prefix and p.startswith(path_prefix + "/") and p[len(path_prefix) + 1:] in _key_set:
                return p[len(path_prefix) + 1:]
            tails = [k for k in all_keys if k.endswith("/" + p)]
            if len(tails) == 1:
                return tails[0]
            base = _by_base.get(p.rsplit("/", 1)[-1], [])
            if len(base) == 1:
                return base[0]
            return None

        _LOC = re.compile(r"^\s*`?([^`:\s()]+?)`?(?::(\d+)(?:\s*[-\u2013]\s*(\d+))?)?(?:[:\s(,].*)?$")

        def _affected(f):
            out = []
            for x in f.get("affected_files") or []:
                if isinstance(x, dict):
                    path, line = str(x.get("file") or x.get("path") or ""), x.get("line")
                else:
                    path, line = str(x), None
                m = _LOC.match(path)
                if not m:
                    continue
                lines = [int(n) for n in (m.group(2), m.group(3)) if n]
                lines += [int(n) for n in re.findall(r"\d+", str(line or ""))[:2]]
                out.append((m.group(1), lines))
            return out

        def _anchors(f):
            """Distinctive code lines quoted in the finding, for locating it."""
            text = f"{f.get('description') or ''}\n{f.get('recommended_remediation') or ''}"
            cands = []
            for b in re.findall(r"```[^\n]*\n(.*?)```", text, re.S):
                for ln in b.split("\n"):
                    s = ln.strip()
                    if len(s) >= 20 and not s.startswith(("#", "//", "/*", "*", "--")):
                        cands.append(s)
            cands += [s.strip() for s in re.findall(r"`([^`\n]{20,})`", text)]
            cands = sorted(set(cands), key=len, reverse=True)
            return cands[:10]

        def _anchor_linenos(content, anchors, hinted):
            lines = content.split("\n")
            hits = set(n for n in hinted if 1 <= n <= len(lines))
            for a in anchors:
                for i, ln in enumerate(lines, 1):
                    if a in ln.strip():
                        hits.add(i)
            return sorted(hits)

        def _dpath(p):
            if p in _owner:
                return _sources[_owner[p][0]][2] + _owner[p][1]
            return _diff_prefix + p

        def _render_file(path, content, centers, budget, cfg, label="File"):
            """The file whole if it fits, else excerpts around `centers`."""
            n = content.count("\n") + 1
            full = (f"### {label}: `{_dpath(path)}` (complete, {n} lines)\n"
                    f"```\n{content}\n```\n")
            if est_tokens(full, cfg["provider"], cfg["model"]) <= budget:
                return full, True
            lines = content.split("\n")
            cs = centers or [1]
            w = 200
            while w >= 8:
                ranges = []
                for c in cs:
                    a, b = max(1, c - w), min(len(lines), c + w)
                    if ranges and a <= ranges[-1][1] + 1:
                        ranges[-1] = (ranges[-1][0], max(ranges[-1][1], b))
                    else:
                        ranges.append((a, b))
                parts = [f"Lines {a}-{b}:\n```\n" + "\n".join(lines[a - 1:b]) + "\n```"
                         for a, b in ranges]
                text = (f"### {label}: `{_dpath(path)}` (EXCERPT of {n} lines; only the "
                        f"regions below are shown)\n" + "\n".join(parts) + "\n")
                if est_tokens(text, cfg["provider"], cfg["model"]) <= budget:
                    return text, False
                w = int(w * 0.6)
            # Pathological lines (minified, generated): cut characters.
            c0 = sum(len(l) + 1 for l in lines[:max(0, cs[0] - 1)])
            span = max(800, budget * 3)
            a = max(0, c0 - span // 2)
            return (f"### {label}: `{_dpath(path)}` (EXCERPT: characters {a}-{a + span} of "
                    f"{len(content)})\n```\n{content[a:a + span]}\n```\n"), False

        # =============================================================
        # Edit parsing and application
        # =============================================================
        def _unfence(s):
            t = s.strip("\n")
            if t.startswith("```") and t.rstrip().endswith("```") and t.count("\n") >= 1:
                t = t.split("\n", 1)[1]
                t = t[:t.rstrip().rfind("```")].rstrip("\n")
                return t
            return s

        def _parse_edit_body(body):
            o = body.find("<<<<<<< OLD")
            if o < 0:
                return None
            m = body.find("\n=======", o)
            n = body.rfind(">>>>>>> NEW")
            if m < 0 or n < 0 or n < m:
                return None
            old = body[o + len("<<<<<<< OLD"):m]
            old = old[1:] if old.startswith("\n") else old
            new = body[m + len("\n======="):n]
            new = new[1:] if new.startswith("\n") else new
            new = new[:-1] if new.endswith("\n") else new
            return _unfence(old), _unfence(new)

        def _tag(text, name):
            m = re.search(rf"<{name}>\s*(.*?)\s*</{name}>", text or "", re.S | re.I)
            return m.group(1).strip() if m else ""

        _VERDICTS = ("PATCH", "NO_PATCH_FALSE_POSITIVE", "NO_PATCH_NEEDS_DESIGN", "NEED_FILES")

        def _parse_author(text):
            text = text or ""
            v = _tag(text, "verdict").upper().replace(" ", "_").replace("-", "_")
            if v not in _VERDICTS:
                m = re.search(r"\b(NO_PATCH_FALSE_POSITIVE|NO_PATCH_NEEDS_DESIGN|NEED_FILES)\b", text)
                v = m.group(1) if m else ("PATCH" if "<edit" in text else v)
            edits = []
            for m in re.finditer(r'<edit\s+file\s*=\s*"([^"]+)"([^>]*)>(.*?)</edit>', text, re.S):
                body = _parse_edit_body(m.group(3))
                create = bool(re.search(r'create\s*=\s*"?true', m.group(2), re.I))
                if body is None:
                    edits.append({"file": m.group(1).strip(), "malformed": True})
                else:
                    edits.append({"file": m.group(1).strip(), "old": body[0],
                                  "new": body[1], "create": create})
            return {"verdict": v, "edits": edits,
                    "observed": _tag(text, "observed"),
                    "rationale": _tag(text, "rationale"),
                    "summary": _tag(text, "summary"),
                    "need_files": [x.strip() for x in
                                   re.findall(r"<need_file>\s*(.*?)\s*</need_file>", text, re.S)
                                   if x.strip()]}

        def _replace_once(text, old, new):
            """(ok, new_text, message). Exact match first, then a line-wise match
            ignoring trailing whitespace, then one ignoring indentation (re-indenting
            NEW by the same offset). A match must be unique."""
            crlf = "\r\n" in text
            nl = "\r\n" if crlf else "\n"
            if crlf:
                old = old.replace("\r\n", "\n").replace("\n", "\r\n")
                new = new.replace("\r\n", "\n").replace("\n", "\r\n")
            # An OLD that starts with indentation only counts where it starts a
            # line. Otherwise "  return x" matches inside "    return x" and the
            # replacement inherits two stray spaces on its first line only --
            # which broke a re-indented Python patch in testing.
            if old[:1] in (" ", "\t"):
                starts, i = [], text.find(old)
                while i >= 0:
                    if i == 0 or text[i - 1] == "\n":
                        starts.append(i)
                    i = text.find(old, i + 1)
                c = len(starts)
                if c == 1:
                    i = starts[0]
                    return True, text[:i] + new + text[i + len(old):], None
            else:
                c = text.count(old)
                if c == 1:
                    return True, text.replace(old, new, 1), None
            if c > 1:
                return False, text, (f"OLD occurs {c} times in the file; include more "
                                     f"surrounding lines so it matches exactly once")
            tl = text.split(nl)
            ol = old.split(nl)
            while ol and not ol[0].strip():
                ol.pop(0)
            while ol and not ol[-1].strip():
                ol.pop()
            if not ol:
                return False, text, "OLD is empty"
            for key, reindent in ((str.rstrip, False), (str.strip, True)):
                kt = [key(x) for x in tl]
                ko = [key(x) for x in ol]
                hits = [i for i in range(len(kt) - len(ko) + 1)
                        if kt[i] == ko[0] and kt[i:i + len(ko)] == ko]
                if len(hits) > 1:
                    return False, text, (f"OLD matches {len(hits)} places (ignoring "
                                         f"whitespace); include more surrounding lines")
                if len(hits) == 1:
                    i = hits[0]
                    nlines = new.split(nl)
                    if reindent:
                        fi = tl[i][:len(tl[i]) - len(tl[i].lstrip())]
                        oi = ol[0][:len(ol[0]) - len(ol[0].lstrip())]
                        nlines = [(fi + l[len(oi):]) if (l.startswith(oi) and l.strip()) else l
                                  for l in nlines]
                    return True, nl.join(tl[:i] + nlines + tl[i + len(ol):]), None
            return False, text, ("OLD was not found in the file. Copy it exactly from the "
                                 "file as shown, including indentation, without line numbers")

        def _syntax(path, text):
            """(True|False|None, label). None = no checker for this file type."""
            ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
            try:
                if ext in ("py", "pyi"):
                    ast.parse(text)
                    return True, "python parses"
                if ext == "json":
                    json.loads(text)
                    return True, "json parses"
                if ext in ("yml", "yaml"):
                    import yaml
                    list(yaml.safe_load_all(text))
                    return True, "yaml parses"
                if ext == "toml":
                    import tomllib
                    tomllib.loads(text)
                    return True, "toml parses"
            except ImportError:
                return None, f"{ext}: no checker on this host"
            except Exception as e:
                return False, f"{type(e).__name__}: {str(e)[:200]}"
            return None, f"{ext or 'no extension'}: unchecked"

        def _apply_all(edits, known):
            """Apply edits to the ORIGINAL files, in order. Returns (work, errors,
            syntax_labels). work = {path: {"before": str|None, "after": str}}."""
            work, errors = {}, []
            for i, e in enumerate(edits, 1):
                if e.get("malformed"):
                    errors.append(f"edit {i} ({e.get('file')}): malformed block; use exactly "
                                  f"'<<<<<<< OLD', '=======' and '>>>>>>> NEW' marker lines")
                    continue
                req = e["file"]
                if e.get("create"):
                    np_ = req.strip().strip("`")
                    while np_.startswith("./"):
                        np_ = np_[2:]
                    np_ = np_.lstrip("/")
                    if _diff_prefix and np_.startswith(_diff_prefix):
                        np_ = np_[len(_diff_prefix):]
                    if np_ in _key_set or np_ in work:
                        errors.append(f"edit {i}: {req} already exists; edit it instead of creating it")
                        continue
                    body = e["new"]
                    work[np_] = {"before": None,
                                 "after": body + ("\n" if body and not body.endswith("\n") else "")}
                    continue
                p = _resolve(req)
                if p is None:
                    errors.append(f"edit {i}: {req} is not a file in the audited source")
                    continue
                if p not in known:
                    errors.append(f"edit {i}: {p} was not shown to you; you may only edit "
                                  f"files you were shown")
                    continue
                if not e["old"].strip():
                    errors.append(f"edit {i} ({p}): OLD is empty; to add a new file use "
                                  f'create="true"')
                    continue
                cur = work.get(p) or {"before": known[p], "after": known[p]}
                ok, newtext, msg = _replace_once(cur["after"], e["old"], e["new"])
                if not ok:
                    errors.append(f"edit {i} ({p}): {msg}")
                    continue
                cur["after"] = newtext
                work[p] = cur
            for p in [p for p, w in work.items() if w["before"] == w["after"]]:
                del work[p]
            labels = {}
            if not errors and not work:
                errors.append("the edits change nothing")
            if not errors:
                for p, w in work.items():
                    after_ok, after_label = _syntax(p, w["after"])
                    if w["before"] is None:
                        before_ok = True
                    else:
                        before_ok, _ = _syntax(p, w["before"])
                    if after_ok is False and before_ok is True:
                        errors.append(f"{p}: the patched file no longer parses: {after_label}")
                    elif after_ok is False:
                        labels[p] = "not checked (the original does not parse either)"
                    else:
                        labels[p] = after_label
            return work, errors, labels

        def _udiff(path, before, after):
            dp = _dpath(path)
            a = (before or "").splitlines(keepends=True)
            b = after.splitlines(keepends=True)
            out = [f"diff --git a/{dp} b/{dp}\n"]
            if before is None:
                out.append("new file mode 100644\n")
            for ln in difflib.unified_diff(a, b, fromfile="/dev/null" if before is None else f"a/{dp}",
                                           tofile=f"b/{dp}", n=3):
                out.append(ln if ln.endswith("\n") else ln + "\n\\ No newline at end of file\n")
            return "".join(out)

        def _changed_ranges(before, after):
            a = (before or "").splitlines()
            b = after.splitlines()
            sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
            return [(i1 + 1, max(i1 + 1, i2)) for tag, i1, i2, _, _ in sm.get_opcodes()
                    if tag != "equal"]

        # =============================================================
        # Prompts
        # =============================================================
        AUTHOR_PROMPT = """You are proposing a fix for ONE security audit finding in an open-source codebase.

The finding was produced by a language model and has NOT been verified. Your first job is to check it against the real code below; your second is to fix it if it is real.

## Steps
1. Locate the construct the finding describes in the files shown. Reported line numbers are approximate.
2. Follow the call chain. A forwarding method that does not validate is not evidence that validation is missing; the check may live in a function it calls. If the right place for the fix is in a file you were not shown, ask for it (see NEED_FILES).
3. Decide, and give exactly one verdict:
   - PATCH: the defect is real and a local change to code, configuration or documentation fixes it.
   - NO_PATCH_FALSE_POSITIVE: the code you were shown does not have this defect. Say precisely which code shows that.
   - NO_PATCH_NEEDS_DESIGN: the defect is real, but fixing it is an architectural or policy decision (a new subsystem, a protocol change, a trade-off the maintainers must choose), not a local change. Say what the decision is.
   - NEED_FILES: you need to read other files first. List them with <need_file> tags (at most {max_extra}). You may use this ONCE; after that you must give a final verdict.

## Rules for a patch
- Minimal: fix the root cause of THIS finding and nothing else. No refactors, renames, reformatting, or unrelated hardening.
- Fix it in the right layer -- where the control belongs, not at one caller when there are several.
- Match the surrounding style and indentation exactly. No new dependencies unless unavoidable.
- Do not modify tests.
- Every edit is a SEARCH/REPLACE block. OLD must be copied EXACTLY from the file as shown, without line numbers, and must match exactly one place in the file; include enough lines to make it unique. Edits apply in order, always to the ORIGINAL files as shown.
- To create a new file, use create="true" with an empty OLD section.

## Answer format (nothing else)
<verdict>PATCH | NO_PATCH_FALSE_POSITIVE | NO_PATCH_NEEDS_DESIGN | NEED_FILES</verdict>
<observed>What the code actually does at the relevant place, with file and function.</observed>
<rationale>Why this verdict; for a patch, why it fixes the root cause and what it does not change.</rationale>
<summary>One line, imperative, suitable as a commit subject.</summary>
<need_file>path/only/for/NEED_FILES</need_file>
<edit file="path/to/file.ext">
<<<<<<< OLD
exact existing lines
=======
replacement lines
>>>>>>> NEW
</edit>
""".replace("{max_extra}", str(MAX_EXTRA_FILES))

        REVIEW_PROMPT = """You are independently reviewing a proposed patch for a security audit finding. You did not write the finding or the patch. Both came from language models and neither has been verified.

Judge:
1. Is the finding real, given the original code shown?
2. Does the patch fix its ROOT CAUSE, in the right layer, for every path that reaches it -- or only one caller, or only the symptom?
3. Does it change behaviour beyond the fix: break legitimate inputs, callers, compatibility, or error handling?
4. Does it introduce a new defect (a bypass, a crash, a resource leak, a weaker default)?

Verdicts:
- ACCEPT: fixes the root cause with no material side effects.
- CONCERNS: fixes it, but something needs a maintainer's attention.
- REJECT: does not fix the root cause, is in the wrong place, breaks behaviour, introduces a defect, or the finding is not real.

Answer in exactly this format and nothing else:
<verdict>ACCEPT | CONCERNS | REJECT</verdict>
<finding_real>yes | no | unsure</finding_real>
<root_cause>yes | partial | no</root_cause>
<behavior>Behaviour changes beyond the fix, or "none".</behavior>
<new_issues>New defects introduced, or "none".</new_issues>
<comments>Your reasoning in a few sentences. If REJECT, say exactly what a correct fix must do.</comments>
"""
        PROMPT_FP = _sha(AUTHOR_PROMPT + "\x00" + REVIEW_PROMPT + "\x00v1")

        def _finding_block(f):
            files = ", ".join(
                (x.get("file", "") + (f":{x.get('line')}" if x.get("line") else ""))
                if isinstance(x, dict) else str(x)
                for x in (f.get("affected_files") or []))
            return (f"## Finding {f.get('global_id')}: {f.get('title', '')}\n\n"
                    f"Severity: {f.get('severity', '?')}  CWE: {f.get('cwe') or 'n/a'}  "
                    f"ASVS: {', '.join(f.get('asvs_sections') or []) or 'n/a'}\n"
                    f"Reported locations (may be approximate): {files or 'n/a'}\n\n"
                    f"### Description\n{str(f.get('description') or '')[:8000]}\n\n"
                    f"### Remediation suggested by the audit\n"
                    f"{str(f.get('recommended_remediation') or '')[:6000]}\n")

        async def _ask(cfg, messages):
            resp, _ = await call_llm(provider=cfg["provider"], model=cfg["model"],
                                     messages=messages, parameters=cfg["params"],
                                     timeout=cfg["timeout"], **_stream_kw(cfg))
            if (not resp or not resp.strip()) and (cfg["params"] or {}).get("reasoning_effort"):
                # Thinking can consume the whole output budget on a large prompt
                # and leave no answer (seen on gemma4-26b in discover and bundle).
                p2 = dict(cfg["params"])
                p2.pop("reasoning_effort", None)
                resp, _ = await call_llm(provider=cfg["provider"], model=cfg["model"],
                                         messages=messages, parameters=p2,
                                         timeout=cfg["timeout"], **_stream_kw(cfg))
            return resp or ""

        # =============================================================
        # Review
        # =============================================================
        async def _review(f, work, diff):
            parts = [REVIEW_PROMPT, "", _finding_block(f), "",
                     "## Proposed patch\n```diff\n" + diff + "```\n",
                     "## Original code around the change"]
            used = est_tokens("\n".join(parts), REVIEW["provider"], REVIEW["model"])
            room = max(2000, REVIEW_BUDGET - used)
            olds = [(p, w) for p, w in work.items() if w["before"] is not None]
            per = max(1500, room // max(1, len(olds)))
            for p, w in olds:
                centers = [(a + b) // 2 for a, b in _changed_ranges(w["before"], w["after"])]
                txt, _ = _render_file(p, w["before"], centers, per, REVIEW)
                parts.append(txt)
            reply = await _ask(REVIEW, [{"role": "user", "content": "\n".join(parts)}])
            v = _tag(reply, "verdict").upper()
            if v not in ("ACCEPT", "CONCERNS", "REJECT"):
                m = re.search(r"\b(ACCEPT|CONCERNS|REJECT)\b", reply or "")
                v = m.group(1) if m else "UNPARSEABLE"
            return {"verdict": v,
                    "finding_real": _tag(reply, "finding_real").lower() or "unsure",
                    "root_cause": _tag(reply, "root_cause").lower(),
                    "behavior": _tag(reply, "behavior"),
                    "new_issues": _tag(reply, "new_issues"),
                    "comments": _tag(reply, "comments") or (reply or "")[:600]}

        # =============================================================
        # One finding, end to end
        # =============================================================
        sem = _asyncio.Semaphore(CONCURRENCY)
        cache_ns = data_store.use_namespace(f"patch-cache:{source_namespace}")

        def _base_result(f):
            return {"finding_id": f.get("global_id"), "title": f.get("title", ""),
                    "severity": f.get("severity", ""), "status": None, "reason": "",
                    "files": [], "extra_files": {}, "diff": "", "summary": "",
                    "observed": "", "rationale": "", "review": None, "syntax": {},
                    "ranges": {}, "drafts": 0}

        async def _draft(f, resolved, hints):
            """Locate -> draft -> apply (with retries) -> review -> revise."""
            res = _base_result(f)
            res["files"] = list(resolved)
            known = _load(resolved)
            anchors = _anchors(f)
            fblock = _finding_block(f)

            head = AUTHOR_PROMPT + "\n\n" + fblock + "\n## Source files\n"
            used = est_tokens(head, AUTHOR["provider"], AUTHOR["model"])
            file_room = max(4000, int(AUTHOR_BUDGET * 0.55) - used)
            per = max(2000, file_room // max(1, len(known)))
            shown = []
            for p in resolved:
                if p in known:
                    txt, _ = _render_file(p, known[p], _anchor_linenos(known[p], anchors,
                                                                       hints.get(p, [])),
                                          per, AUTHOR)
                    shown.append(txt)
            dirs = {posixpath.dirname(p) for p in resolved}
            siblings = sorted(k for k in all_keys
                              if posixpath.dirname(k) in dirs and k not in known)[:80]
            sib_block = ("\n## Other files in the same directories (you may request these "
                         "or any other path in the repository)\n" +
                         "\n".join(_dpath(s) for s in siblings) + "\n") if siblings else ""
            msgs = [{"role": "user", "content": head + "\n".join(shown) + sib_block}]

            reply = await _ask(AUTHOR, msgs)
            res["drafts"] += 1
            parsed = _parse_author(reply)

            # One round of extra files.
            if parsed["verdict"] == "NEED_FILES":
                extra, unknown = [], []
                for nf in parsed["need_files"][:MAX_EXTRA_FILES]:
                    r = _resolve(nf)
                    if r and r not in known and r not in extra:
                        extra.append(r)
                    elif not r:
                        unknown.append(nf)
                got = _load(extra)
                room = max(2000, AUTHOR_BUDGET - est_msgs(msgs, AUTHOR) - 4000)
                per2 = max(1500, room // max(1, len(got) or 1))
                blocks = []
                for p in extra:
                    if p in got:
                        known[p] = got[p]
                        res["extra_files"][p] = _sha(got[p])
                        blocks.append(_render_file(p, got[p],
                                                   _anchor_linenos(got[p], anchors, []),
                                                   per2, AUTHOR)[0])
                note = (f"\nThese paths do not exist in the audited source: "
                        f"{', '.join(unknown)}\n") if unknown else ""
                msgs += [{"role": "assistant", "content": reply},
                         {"role": "user", "content": "## Requested files\n" +
                          ("\n".join(blocks) or "(none of the requested paths could be found)\n")
                          + note + "\nNow give your FINAL answer. NEED_FILES is no longer "
                          "available."}]
                reply = await _ask(AUTHOR, msgs)
                res["drafts"] += 1
                parsed = _parse_author(reply)

            async def _converge(reply, parsed):
                """Re-draft until the edits apply or attempts run out."""
                for attempt in range(1, ATTEMPTS + 1):
                    v = parsed["verdict"]
                    if v in ("NO_PATCH_FALSE_POSITIVE", "NO_PATCH_NEEDS_DESIGN"):
                        return reply, parsed, None, None, None
                    if v != "PATCH" or not parsed["edits"]:
                        errs = [f"expected <verdict>PATCH</verdict> with at least one <edit> "
                                f"block, or a NO_PATCH verdict; got verdict "
                                f"{v or 'none'} with {len(parsed['edits'])} edit(s)"]
                        work, labels = None, None
                    else:
                        work, errs, labels = _apply_all(parsed["edits"], known)
                        if not errs:
                            return reply, parsed, work, labels, None
                    if attempt == ATTEMPTS:
                        return reply, parsed, None, None, errs
                    msgs.extend([{"role": "assistant", "content": reply},
                                 {"role": "user", "content":
                                  "Your answer could not be applied:\n- " + "\n- ".join(errs) +
                                  "\n\nReturn your COMPLETE answer again, in the same format, "
                                  "with the full set of edits (they replace your previous ones)."}])
                    if est_msgs(msgs, AUTHOR) > AUTHOR_BUDGET:
                        return reply, parsed, None, None, errs + ["conversation exceeded the "
                                                                  "context budget"]
                    reply = await _ask(AUTHOR, msgs)
                    res["drafts"] += 1
                    parsed = _parse_author(reply)
                return reply, parsed, None, None, ["no attempts left"]

            def _finish_no_patch(parsed):
                v = parsed["verdict"]
                res["status"] = "false_positive" if v == "NO_PATCH_FALSE_POSITIVE" else "needs_design"
                res["observed"] = parsed["observed"]
                res["rationale"] = parsed["rationale"]
                res["reason"] = (parsed["rationale"] or parsed["observed"])[:1200]
                return res

            reply, parsed, work, labels, errs = await _converge(reply, parsed)
            if errs:
                res["status"] = "failed"
                res["reason"] = "; ".join(errs)[:1200]
                return res
            if work is None:
                return _finish_no_patch(parsed)

            revisions_left = REVISIONS
            while True:
                diff = "".join(_udiff(p, w["before"], w["after"]) for p, w in sorted(work.items()))
                res.update(diff=diff, summary=parsed["summary"], observed=parsed["observed"],
                           rationale=parsed["rationale"], syntax=labels,
                           ranges={p: _changed_ranges(w["before"], w["after"])
                                   for p, w in work.items() if w["before"] is not None})
                try:
                    review = await _review(f, work, diff)
                except Exception as e:
                    review = {"verdict": "UNAVAILABLE", "finding_real": "unsure",
                              "comments": f"review call failed: {type(e).__name__}: {e}"}
                res["review"] = review
                if review["verdict"] != "REJECT" or revisions_left <= 0:
                    break
                revisions_left -= 1
                msgs.extend([{"role": "assistant", "content": reply},
                             {"role": "user", "content":
                              "An independent reviewer REJECTED this patch:\n\n"
                              f"Finding real: {review.get('finding_real')}\n"
                              f"Fixes root cause: {review.get('root_cause')}\n"
                              f"Behaviour changes: {review.get('behavior')}\n"
                              f"New issues: {review.get('new_issues')}\n"
                              f"Comments: {review.get('comments')}\n\n"
                              "Revise. Return your COMPLETE answer in the same format; the "
                              "edits replace your previous ones and apply to the ORIGINAL files. "
                              "If the reviewer has shown the finding is not real, or that no "
                              "local change can fix it, give the matching NO_PATCH verdict."}])
                if est_msgs(msgs, AUTHOR) > AUTHOR_BUDGET:
                    break
                r2 = await _ask(AUTHOR, msgs)
                res["drafts"] += 1
                r2, p2, w2, l2, e2 = await _converge(r2, _parse_author(r2))
                if e2:
                    break                       # keep the reviewed draft
                if w2 is None:
                    res.update(diff="", review=review)
                    return _finish_no_patch(p2)
                reply, parsed, work, labels = r2, p2, w2, l2

            rv = (res["review"] or {}).get("verdict")
            res["status"] = {"ACCEPT": "proposed_accepted", "CONCERNS": "proposed_concerns",
                             "REJECT": "proposed_rejected"}.get(rv, "proposed_unreviewed")
            return res

        async def _process(f):
            gid = f.get("global_id")
            ann = cmp_by_id.get(gid) or {}
            res = _base_result(f)
            sev = str(f.get("severity") or "").strip().lower()
            if sev.startswith("info"):
                res.update(status="skipped_informational",
                           reason="informational findings are not patched")
                return res
            pd = ann.get("previously_decided") or {}
            if pd.get("applied"):
                _d = pd.get("decision") or {}
                res.update(status="skipped_decided",
                           reason=(f"decided before as {str(pd.get('disposition') or '').replace('_', ' ')}"
                                   f" by {str(_d.get('by') or 'a person').replace('human:', '')}: "
                                   f"{_d.get('why') or ''}").strip())
                return res
            _same = [r for r in ann.get("same_as") or [] if r.get("confidence") == "high"]
            if _same:
                res.update(status="skipped_duplicate",
                           reason=f"the same finding as {_same[0].get('number')} in this run")
                return res
            if ann.get("rejected_by"):
                nums = ", ".join(f"#{r.get('number')}" for r in ann["rejected_by"])
                res.update(status="skipped_not_planned",
                           reason=f"matches issue(s) closed as not planned: {nums}")
                return res
            if ann.get("addressed_by"):
                nums = ", ".join(f"#{r.get('number')}" for r in ann["addressed_by"])
                res.update(status="skipped_open_pr",
                           reason=f"an open PR may already fix this: {nums}")
                return res
            if _sev_rank(sev) < MIN_SEVERITY_RANK:
                res.update(status="skipped_below_severity",
                           reason=f"below ASVS_PATCH_MIN_SEVERITY ({MIN_SEVERITY})")
                return res

            resolved, hints, unresolved = [], {}, []
            for p, lines in _affected(f):
                r = _resolve(p)
                if r is None:
                    unresolved.append(p)
                    continue
                if r not in resolved:
                    resolved.append(r)
                hints.setdefault(r, []).extend(lines)
            resolved = [p for p in resolved if p in _load(resolved)]
            if not resolved:
                res.update(status="unlocated",
                           reason=("none of the reported files exist in the audited source"
                                   + (" or the dependency code audited with it"
                                      if extra_source_namespaces else "")
                                   + (f": {', '.join(unresolved[:5])}" if unresolved else
                                      " (the finding names no files)")))
                return res

            core = json.dumps({k: f.get(k) for k in ("title", "severity", "cwe", "description",
                                                     "recommended_remediation", "affected_files",
                                                     "asvs_sections")},
                              sort_keys=True, default=str)
            known = _load(resolved)
            ckey = "patch-" + _sha("\x00".join(
                [core, PROMPT_FP, AUTHOR["model"], REVIEW["model"], str(REVISIONS)]
                + [f"{p}:{_sha(known[p])}" for p in resolved]))
            try:
                hit = cache_ns.get(ckey)
            except Exception:
                hit = None
            if isinstance(hit, dict) and hit.get("status"):
                xf = hit.get("extra_files") or {}
                cur = _load(list(xf))
                if all(p in cur and _sha(cur[p]) == h for p, h in xf.items()):
                    hit = dict(hit, finding_id=gid, title=f.get("title", ""),
                               severity=f.get("severity", ""))
                    print(f"[patch] {gid}: cached ({hit['status']})", flush=True)
                    return hit

            async with sem:
                print(f"[patch] {gid}: drafting against {len(resolved)} file(s)", flush=True)
                try:
                    out = await _draft(f, resolved, hints)
                except Exception as e:
                    res.update(status="error", reason=f"{type(e).__name__}: {str(e)[:500]}",
                               files=resolved)
                    print(f"[patch] {gid}: ERROR {res['reason']}", flush=True)
                    return res
            print(f"[patch] {gid}: {out['status']} after {out['drafts']} draft(s)"
                  + (f", review {out['review']['verdict']}" if out.get("review") else ""),
                  flush=True)
            if out["status"] not in ("error", "failed"):
                try:
                    cache_ns.set(ckey, out)
                except Exception as e:
                    print(f"[patch] {gid}: cache write failed ({e})", flush=True)
            return out

        results = await _asyncio.gather(*[_process(f) for f in findings])
        by_id = {r["finding_id"]: r for r in results}

        # =============================================================
        # Memory (ASVS_MEMORY): the patch verdict on each finding, for
        # triage, and guidance proposed from disputes (scans that remember).
        # A dispute is a proposal, never a decision: the drafter can be
        # wrong (it once argued from the wrong codebase). "Files not found"
        # is a gap in the pipeline, not evidence, so it proposes nothing.
        # =============================================================
        dispute_proposals = {}
        _audited_root = "/".join(source_id.split(" @ ")[0].split("/")[:2]) if source_id else ""
        _mflag = (os.environ.get("ASVS_MEMORY") or "").strip().lower() in ("1", "true", "yes", "on")
        # A run the orchestrator marked broken teaches memory nothing.
        _pm = globals().get("memory") if (_mflag and params.get("memory", True) is not False) else None
        if _pm is not None and getattr(_pm, "enabled", False) and getattr(_pm, "can_write", False) \
                and _audited_root:
            try:
                _have = await _pm.search(None, include_inactive=True, limit=1000,
                                         origins=[f"proposal:guidance:{_audited_root}"])
                _have_summaries = {h.get("summary") for h in _have}
            except Exception:
                _have_summaries = set()
            _noted = 0
            for r in results:
                ann = cmp_by_id.get(r["finding_id"]) or {}
                mid = ann.get("memory_id")
                if not mid or ann.get("seen_again"):
                    continue
                ev = dict(ann.get("evidence") or {})
                ev["patch"] = {"status": r["status"],
                               "reason": " ".join(str(r.get("reason") or r.get("summary") or "").split())[:600]}
                disputed = r["status"] == "false_positive" or (
                    str(r["status"]).startswith("proposed")
                    and (r.get("review") or {}).get("finding_real") == "no")
                observed = " ".join(str(r.get("observed") or r.get("reason") or "").split())[:1500]
                if disputed and (ev.get("suggested") or {}).get("kind") in (None, "valid"):
                    if any(m.get("relation") == "fixed" for m in ev.get("matches") or []):
                        ev["suggested"] = {"kind": "fp_context", "confidence": "medium",
                                           "why": f"Disputed while patching, and a matching issue was closed as fixed: {observed[:300]}",
                                           "guidance": f"{r.get('title')}: {observed} Don't report this unless that code changes."}
                    else:
                        ev["suggested"] = {"kind": "fp_wrong", "confidence": "low",
                                           "why": f"Disputed while patching: {observed[:300]}"}
                try:
                    await _pm.annotate(mid, ev)
                    _noted += 1
                except Exception as e:
                    print(f"[patch] WARN: could not note the patch verdict on {mid} ({e})", flush=True)
                if r["status"] == "false_positive" and observed:
                    _sum = " ".join(f"{_audited_root}: {r.get('title')} (disputed while patching)".split())[:300]
                    if _sum in _have_summaries:
                        continue
                    try:
                        pid = await _pm.write(
                            summary=_sum, type="convention", title=f"Disputed: {r.get('title')}",
                            body=(f"{observed}\n\nThe patch step found this while writing a fix for "
                                  f"{r['finding_id']} and judged the finding not real. Don't report it "
                                  f"unless that code changes.\n"),
                            source=[mid], origin=f"proposal:guidance:{_audited_root}",
                            model=AUTHOR["model"])
                        dispute_proposals[r["finding_id"]] = {"id": pid, "summary": _sum}
                        _have_summaries.add(_sum)
                    except Exception as e:
                        print(f"[patch] WARN: could not propose guidance ({e})", flush=True)
            print(f"[patch] memory: patch verdict noted on {_noted} finding(s), "
                  f"{len(dispute_proposals)} guidance proposal(s) from disputes", flush=True)

        # =============================================================
        # Overlaps: two patches touching the same lines cannot both apply
        # =============================================================
        proposed = [r for r in results if str(r["status"]).startswith("proposed")]
        for r in proposed:
            r["overlaps"] = []
        for i, a in enumerate(proposed):
            for b in proposed[i + 1:]:
                for p, ra in (a.get("ranges") or {}).items():
                    for x1, x2 in ra:
                        if any(x1 <= y2 + 3 and y1 <= x2 + 3
                               for y1, y2 in (b.get("ranges") or {}).get(p, [])):
                            if b["finding_id"] not in a["overlaps"]:
                                a["overlaps"].append(b["finding_id"])
                                b["overlaps"].append(a["finding_id"])

        # =============================================================
        # Artifacts
        # =============================================================
        GH = "https://api.github.com"
        gh_headers = {"Authorization": f"token {token}",
                      "Accept": "application/vnd.github+json",
                      "X-GitHub-Api-Version": "2022-11-28"}
        rr = await http_client.get(f"{GH}/repos/{out_repo}", headers=gh_headers)
        if rr.status_code != 200:
            return {"outputText": json.dumps({"error": f"cannot read {out_repo}: HTTP "
                                                       f"{rr.status_code} {rr.text[:200]}"})}
        branch = rr.json().get("default_branch") or "main"

        def _rel(gid):
            return (f"{SUBDIR}/" if SUBDIR else "") + f"{gid}.patch"

        def _abs(gid):
            return f"https://github.com/{out_repo}/blob/{branch}/{directory}/{_rel(gid)}"

        def _one_line(s, n=220):
            s = re.sub(r"\s+", " ", str(s or "")).strip().replace("|", "\\|")
            if len(s) <= n:
                return s
            # Cut at a sentence end when there is one in the second half, and
            # never inside a code span or bold: a cut there left an opening
            # ` or ** that ran over the rest of the line.
            cut = s[:n - 1]
            _dot = cut.rfind(". ")
            if _dot > n // 2:
                return cut[:_dot + 1]
            cut = cut.rstrip()
            if cut.count("`") % 2:
                cut = cut[:cut.rfind("`")].rstrip()
            if cut.count("**") % 2:
                cut = cut[:cut.rfind("**")].rstrip()
            return cut + "\u2026"

        _STATUS_TEXT = {
            "proposed_accepted": "proposed, review accepted",
            "proposed_concerns": "proposed, review raised concerns",
            "proposed_rejected": "proposed, review REJECTED",
            "proposed_unreviewed": "proposed, not reviewed",
            "false_positive": "no patch: disputed as a false positive",
            "needs_design": "no patch: needs a design decision",
            "unlocated": "no patch: reported files not found",
            "failed": "no patch: drafting failed",
            "error": "no patch: error",
            "skipped_open_pr": "skipped: open PR",
            "skipped_not_planned": "skipped: closed as not planned",
            "skipped_informational": "skipped: informational",
            "skipped_decided": "skipped: decided before",
            "skipped_duplicate": "skipped: duplicate in this run",
            "skipped_below_severity": "skipped: below the severity patched in this run",
        }

        def _patch_file(r, f):
            rv = r.get("review") or {}
            lines = [
                f"From: asvs_propose_patches",
                f"Subject: [PATCH] {r['finding_id']}: {r.get('summary') or r.get('title')}",
                "",
                f"Finding:     {r['finding_id']} - {r.get('title')} ({r.get('severity')})",
                f"ASVS:        {', '.join(f.get('asvs_sections') or []) or '-'}",
                f"CWE:         {f.get('cwe') or '-'}",
                f"Source:      {source_id or '-'}",
            ]
            _repos = sorted({_repo_of(p) for p in (r.get("ranges") or {})} or {_sources[0][1]})
            if len(_repos) == 1:
                lines.append(f"Repository:  {_repos[0]}")
            else:
                lines.append(f"Repository:  {', '.join(_repos)} -- each file's hunks apply in "
                             f"its own repository")
            lines += [
                f"Status:      {_STATUS_TEXT.get(r['status'], r['status'])}",
                f"Syntax:      " + ("; ".join(f"{_dpath(p)}: {l}" for p, l in
                                              sorted((r.get('syntax') or {}).items())) or "-"),
                "Provenance:  PRV:L / VFY:U -- drafted by a language model, reviewed by",
                "             another, verified by nobody. Read it before applying it.",
            ]
            if r.get("overlaps"):
                lines.append(f"Overlaps:    touches the same lines as "
                             f"{', '.join(sorted(r['overlaps']))}; apply one, then re-check "
                             f"the other.")
            lines += ["", "Observed:"] + [f"  {x}" for x in
                                          (r.get("observed") or "-").splitlines()]
            lines += ["", "Rationale:"] + [f"  {x}" for x in
                                           (r.get("rationale") or "-").splitlines()]
            lines += ["", f"Independent review: {rv.get('verdict', '-')}"
                          f" (finding real: {rv.get('finding_real', '-')}, root cause: "
                          f"{rv.get('root_cause', '-') or '-'})"]
            for k in ("behavior", "new_issues", "comments"):
                if rv.get(k):
                    lines.append(f"  {k.replace('_', ' ').capitalize()}:")
                    lines += [f"    {x}" for x in str(rv[k]).splitlines()]
            lines += ["", "Apply with:  git apply --check <file> && git apply <file>", "---", ""]
            return "\n".join(lines) + r["diff"]

        patch_files = {}
        f_by_id = {f.get("global_id"): f for f in findings}
        for r in proposed:
            patch_files[_rel(r["finding_id"])] = _patch_file(r, f_by_id[r["finding_id"]])

        counts = {}
        for r in results:
            counts[r["status"]] = counts.get(r["status"], 0) + 1

        def _link_text(gid, absolute):
            r = by_id.get(gid)
            if not r or r["status"] in ("skipped_informational", "error"):
                return None
            if str(r["status"]).startswith("proposed"):
                href = _abs(gid) if absolute else _rel(gid)
                return (f"**Proposed patch:** [{gid}.patch]({href}) \u2014 "
                        f"{_STATUS_TEXT[r['status']]}")
            return f"**Patch:** {_STATUS_TEXT.get(r['status'], r['status'])} \u2014 {_one_line(r['reason'])}"

        # What the cross-reference matched, written onto the finding itself,
        # so nobody has to open a second document and join on the id.
        _KNOWN_KINDS = (("tracked_by", "open"), ("addressed_by", "an open PR"),
                        ("fixed_by", "closed as completed"),
                        ("rejected_by", "closed as not planned"))
        _KNOWN_SHORT = {"tracked_by": "open issue", "addressed_by": "open PR",
                        "fixed_by": "closed, completed", "rejected_by": "closed, not planned"}

        def _known_refs(gid):
            a = cmp_by_id.get(gid) or {}
            out = []
            for kind, _ in _KNOWN_KINDS:
                for r in a.get(kind) or []:
                    if isinstance(r, dict) and r.get("number") is not None:
                        out.append((kind, r))
            return out

        _audited_repo = "/".join(source_id.split(" @ ")[0].split("/")[:2])

        def _ref_name(r):
            _repo = r.get("repo") or ""
            if _repo and _repo != _audited_repo:
                return f"{_repo}#{r['number']}"
            return f"#{r['number']}"

        def _known_text(gid):
            refs = _known_refs(gid)
            a = cmp_by_id.get(gid) or {}
            parts = []
            for r in a.get("same_as") or []:
                parts.append(f"the same finding as {r.get('number')} in this run")
            pd = a.get("previously_decided") or {}
            if pd and not pd.get("applied"):
                _d = pd.get("decision") or {}
                parts.append(f"decided before as {str(pd.get('disposition') or '').replace('_', ' ')} "
                             f"by {str(_d.get('by') or 'a person').replace('human:', '')} "
                             f"({pd.get('why_not')}); check it again")
            elif a.get("seen_again") and not pd:
                parts.append("found by an earlier scan, not decided yet")
            if not refs and not parts:
                return None
            for kind, r in refs:
                name = _ref_name(r)
                if r.get("url"):
                    name = f"[{name}]({r['url']})"
                title = _one_line(r.get("title"), 120).replace("*", "")
                if kind == "tracked_by":
                    parts.append(f"tracked by {name}, *{title}*, open")
                elif kind == "addressed_by":
                    parts.append(f"may be fixed by {name}, *{title}*, an open PR")
                else:
                    parts.append(f"matches {name}, *{title}*, {dict(_KNOWN_KINDS)[kind]}")
            text = "**Known:** " + "; ".join(parts) + "."
            if a.get("proposals") or gid in dispute_proposals:
                text += " Proposed guidance is waiting in triage."
            return text

        def _known_short(gid):
            return "; ".join(f"{_ref_name(r)} {_KNOWN_SHORT[kind]}"
                             for kind, r in _known_refs(gid))

        def _insert_links(md, header_re, absolute, bullet=False):
            if not md:
                return md
            out, in_fence, inserted = [], False, 0
            lines = md.split("\n")
            for i, ln in enumerate(lines):
                out.append(ln)
                if ln.lstrip().startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue
                m = header_re.match(ln)
                if not m:
                    continue
                nxt = next((x for x in lines[i + 1:i + 4] if x.strip()), "")
                if any(k in nxt for k in ("Proposed patch:", "**Patch:**", "**Known:**")):
                    continue                    # already linked (idempotent)
                add = [t for t in ((None if bullet else _known_text(m.group(1))),
                                   _link_text(m.group(1), absolute)) if t]
                for t in add:
                    out += ["", ("- " if bullet else "") + t]
                if add:
                    out.append("")
                    inserted += 1
            return "\n".join(out)

        # Findings an earlier decision applied to leave the main list for an
        # appendix, with the decision linked: the list then holds only what
        # still needs someone to look at it. Moved, never deleted.
        decided = {gid: a["previously_decided"] for gid, a in cmp_by_id.items()
                   if (a.get("previously_decided") or {}).get("applied")}

        def _move_decided(md, start_re, end_re, title):
            if not md or not decided:
                return md
            out, moved, block, in_fence = [], [], None, False
            for ln in md.split("\n"):
                fence = ln.lstrip().startswith("```")
                if not in_fence and not fence:
                    m = start_re.match(ln)
                    if m or end_re.match(ln):
                        if block is not None:
                            moved.append(block)
                            block = None
                        if m and m.group(1) in decided:
                            block = (m.group(1), [ln])
                            continue
                if fence:
                    in_fence = not in_fence
                if block is None:
                    out.append(ln)
                else:
                    block[1].append(ln)
            if block is not None:
                moved.append(block)
            if not moved:
                return md
            rows = ["", f"## {title}", "",
                    "An earlier scan found each of these, and a person decided it. The same "
                    "finding at the same place, matched with high confidence, where none of "
                    "the files it names has changed since. They still count in the totals above.",
                    "", "| Finding | Decided | By | Why | Earlier finding |", "|---|---|---|---|---|"]
            for gid, lines_ in moved:
                head = lines_[0]
                pd = decided[gid]
                d = pd.get("decision") or {}
                ttl = re.sub(r"^#+\s*(?:Issue:\s*)?" + re.escape(gid) + r"\s*[:\-]?\s*", "", head)
                rows.append(f"| {gid}: {_one_line(ttl, 120)} | "
                            f"{str(pd.get('disposition') or '').replace('_', ' ')} | "
                            f"{str(d.get('by') or '-').replace('human:', '')} | "
                            f"{_one_line(d.get('why'), 200) or '-'} | {pd.get('number') or '-'} "
                            f"(`{pd.get('entry') or '-'}`) |")
            rows.append("")
            for gid, lines_ in moved:
                rows += [l for l in lines_] + [""]
            return "\n".join(out).rstrip("\n") + "\n" + "\n".join(rows).rstrip("\n") + "\n"

        def _suggested_guidance_md():
            props = []
            for gid, a in sorted(cmp_by_id.items()):
                for r in a.get("rejected_by") or []:
                    if a.get("proposals"):
                        props.append(f"- {a.get('title')}: declined in #{r.get('number')} ({gid})")
                        break
            for gid, p_ in sorted(dispute_proposals.items()):
                props.append(f"- {p_['summary']} ({gid})")
            if not props:
                return ""
            return ("\n## Suggested guidance\n\nProposed by this run and waiting in triage, on "
                    "the run's Memory page. Nothing reaches a scan until a person accepts it.\n\n"
                    + "\n".join(props) + "\n")

        def _fill_pipeline(md):
            """The cross-reference's Pipeline column, from what this step did."""
            if not md:
                return md
            out = []
            for ln in md.split("\n"):
                m = re.match(r"^\| (FINDING-\d+) \|", ln)
                r = by_id.get(m.group(1)) if m else None
                if r:
                    cells = re.split(r"(?<!\\)\|", ln)
                    if len(cells) >= 8:
                        st = _STATUS_TEXT.get(r["status"], r["status"])
                        if str(r["status"]).startswith("proposed"):
                            st = f"[{st}]({_rel(r['finding_id'])})"
                        cells[5] = f" {st} "
                        ln = "|".join(cells)
                out.append(ln)
            return "\n".join(out)

        # Index
        idx = [
            "# Proposed Patches", "",
            f"Source: `{source_id or source_namespace}`  ",
            f"Drafted by `{AUTHOR['provider']}/{AUTHOR['model']}`, reviewed by "
            f"`{REVIEW['provider']}/{REVIEW['model']}`.", "",
            "Every patch below was written by a language model and checked by another; no "
            "person has verified any of them. Each applies cleanly to the audited commit "
            "(`git apply --check`), and Python, JSON, YAML and TOML files were parse-checked. "
            "Nothing else was run.", "",
            "| Outcome | Findings |", "|---|---:|",
        ]
        for st in _STATUS_TEXT:
            if counts.get(st):
                idx.append(f"| {_STATUS_TEXT[st]} | {counts[st]} |")
        idx += ["", "| Finding | Severity | Outcome | Patch | Known | Notes |",
                "|---|---|---|---|---|---|"]
        for r in sorted(results, key=lambda r: r["finding_id"]):
            link = (f"[{r['finding_id']}.patch]({_rel(r['finding_id'])})"
                    if str(r["status"]).startswith("proposed") else "-")
            note = r.get("summary") if str(r["status"]).startswith("proposed") else r.get("reason")
            if r.get("overlaps"):
                note = f"{note or ''} (overlaps {', '.join(sorted(r['overlaps']))})"
            idx.append(f"| {r['finding_id']} | {r.get('severity', '')} | "
                       f"{_STATUS_TEXT.get(r['status'], r['status'])} | {link} | "
                       f"{_one_line(_known_short(r['finding_id']), 120) or '-'} | "
                       f"{_one_line(note, 160) or '-'} |")
        disputed = [r for r in results if r["status"] == "false_positive" or
                    (str(r["status"]).startswith("proposed") and
                     (r.get("review") or {}).get("finding_real") == "no")]
        if disputed:
            idx += ["", "## Findings disputed while patching", "",
                    "Writing a fix forces a concrete look at the code. These findings were "
                    "judged not real by the drafting model or by the reviewer; their "
                    "`_cvss_annotations.md` records were moved to `CNF:L` / `DEC:Track`.", ""]
            for r in disputed:
                why = r.get("reason") if r["status"] == "false_positive" else \
                    (r.get("review") or {}).get("comments")
                idx.append(f"- **{r['finding_id']}** {_one_line(r.get('title'), 100)}: "
                           f"{_one_line(why, 400)}")
        index_md = "\n".join(idx) + "\n"

        # Re-link the reports consolidate already published.
        files_to_commit = {}
        for rel, body in patch_files.items():
            files_to_commit[f"{directory}/{rel}"] = body
        files_to_commit[f"{directory}/_proposed_patches.md"] = index_md

        cons_ns = data_store.use_namespace(consolidation_namespace) if consolidation_namespace else None

        def _mirror(key):
            if cons_ns is None:
                return ""
            try:
                v = cons_ns.get(key)
                return v if isinstance(v, str) else ""
            except Exception:
                return ""

        # TOP RISKS THE REVIEW DISPUTES. The executive summary is written
        # before this step, so its Top 5 can lead with a finding the patch
        # review then calls a false positive (a 17k-file gateway: 3 of its 4
        # Highs). Say so on the line; the order and the counts stay as they
        # are, since a dispute is a model's opinion too.
        _TOP_NOTE = {"false_positive": "patch review disputes this as a false positive",
                     "skipped_duplicate": "duplicate",
                     "skipped_not_planned": "the project closed this as not planned",
                     "skipped_open_pr": "an open PR may already fix this"}

        def _mark_top_risks(md):
            if not md:
                return md
            out, in_top, marked = [], False, 0
            for ln in md.split("\n"):
                if re.match(r"^#{2,3}\s", ln):
                    in_top = bool(re.match(r"^#{2,3}\s+Top \d+ Risks", ln))
                elif in_top and re.match(r"^\s*\d+\.\s", ln) and "*(" not in ln:
                    m = re.search(r"\b(FINDING-\d+)\b", ln)
                    r = by_id.get(m.group(1)) if m else None
                    note = _TOP_NOTE.get((r or {}).get("status"))
                    if note:
                        if r["status"] == "skipped_duplicate":
                            _d = re.search(r"FINDING-\d+", str(r.get("reason") or ""))
                            note = f"duplicate of {_d.group(0)}" if _d else note
                        ln = f"{ln.rstrip()} *({note})*"
                        marked += 1
                out.append(ln)
            if marked:
                print(f"[patch] marked {marked} Top-risk line(s) with the review's verdict",
                      flush=True)
            return "\n".join(out)

        relinked = []
        cmd = _mirror("final:consolidated.md")
        if cmd:
            files_to_commit[f"{directory}/consolidated.md"] = _mark_top_risks(_move_decided(_insert_links(
                cmd, re.compile(r"^#### (FINDING-\d+)\b"), absolute=False),
                re.compile(r"^#### (FINDING-\d+)\b"), re.compile(r"^#{1,3} "), "Previously decided"))
            relinked.append("consolidated.md")
        imd = _mirror("final:issues.md")
        if imd:
            # Absolute links: issue bodies get pasted into GitHub issues,
            # where a relative link would point nowhere.
            files_to_commit[f"{directory}/issues.md"] = _move_decided(_insert_links(
                imd, re.compile(r"^## Issue: (FINDING-\d+)\b"), absolute=True),
                re.compile(r"^## Issue: (FINDING-\d+)\b"), re.compile(r"^#{1,2} "), "Previously decided")
            relinked.append("issues.md")
        if xref_md:
            # The table form fills its Pipeline column; a cross-reference
            # from an older compare agent (one section per finding) gets a
            # bullet under each finding, as before.
            files_to_commit[f"{directory}/issues_cross_reference.md"] = _fill_pipeline(
                _insert_links(xref_md, re.compile(r"^## (FINDING-\d+)\b"),
                              absolute=False, bullet=True)).rstrip("\n") + "\n" + _suggested_guidance_md()
            relinked.append("issues_cross_reference.md")
        if not cmd or not imd:
            print("[patch] WARN: consolidate's mirrored outputs were not found "
                  f"({consolidation_namespace or 'no consolidation_namespace given'}); "
                  "consolidated.md / issues.md will not link to patches", flush=True)

        # Feed disputes back into the CVSS++ annotations.
        amd = _mirror("final:_cvss_annotations.md")
        if amd:
            disputed_ids = {r["finding_id"]: r for r in disputed}
            out_lines, cur = [], None
            for ln in amd.split("\n"):
                hm = re.match(r"^### (FINDING-\d+)\s*$", ln)
                if hm:
                    cur = hm.group(1)
                elif ln.startswith("## "):
                    cur = None
                row = re.match(r"^\| (FINDING-\d+) \|", ln)
                if row and row.group(1) in disputed_ids:
                    cells = ln.split("|")
                    if len(cells) >= 9:
                        cells[5], cells[6] = " Track ", " L "
                        cells[7] = cells[7].rstrip() + "; disputed while patching "
                    ln = "|".join(cells)
                elif cur in disputed_ids and ln.startswith("CVSS++:"):
                    ln = re.sub(r"CNF:[A-Z]+", "CNF:L", ln)
                    ln = re.sub(r"DEC:[A-Za-z*]+", "DEC:Track", ln)
                out_lines.append(ln)
            amd2 = "\n".join(out_lines).rstrip("\n") + "\n\n## Patch agent\n\n"
            amd2 += ("Confidence was lowered for findings disputed while a fix was being "
                     "written; see `_proposed_patches.md`.\n\n"
                     "| Finding | Patch outcome |\n|---|---|\n")
            for r in sorted(results, key=lambda r: r["finding_id"]):
                st = _STATUS_TEXT.get(r["status"], r["status"])
                if str(r["status"]).startswith("proposed"):
                    st = f"[{st}]({_rel(r['finding_id'])})"
                amd2 += f"| {r['finding_id']} | {st} |\n"
            files_to_commit[f"{directory}/_cvss_annotations.md"] = amd2
            relinked.append("_cvss_annotations.md")

        # CouchDB copy, independent of GitHub.
        try:
            pns = data_store.use_namespace(f"patches:{directory}")
            slim = [{k: v for k, v in r.items() if k != "diff"} for r in results]
            pns.set_many({**patch_files, "_proposed_patches.md": index_md,
                          "index.json": json.dumps(slim, default=str)})
            for _old in list(pns.list_keys() or []):
                if str(_old).endswith(".patch") and _old not in patch_files:
                    pns.delete(_old)
        except Exception as e:
            print(f"[patch] WARN: CouchDB copy failed ({type(e).__name__}: {e})", flush=True)

        # One commit for everything.
        commit_sha, commit_err = None, None
        message = (f"Add {len(patch_files)} proposed patch(es) and link them from the reports"
                   + (f" [source: {source_id}]" if source_id else ""))
        tree_entries = [{"path": p, "mode": "100644", "type": "blob", "content": body}
                        for p, body in files_to_commit.items()]
        # PATCHES FROM EARLIER RUNS GO. Runs that share an output folder
        # (same repo, commit and day: the rai-governor experiments of
        # 2026-12-10) each added their own FINDING-NNN.patch files and left
        # the others', so the folder held patches for findings that run never
        # had. Any FINDING-NNN.patch in this run's patch folder that this run
        # did not write is deleted in the same commit.
        _patch_dir = f"{directory}/{SUBDIR}" if SUBDIR else directory
        _stale_re = re.compile(r"^FINDING-\d+\.patch$")
        stale = []
        for attempt in range(5):
            try:
                ref = await http_client.get(f"{GH}/repos/{out_repo}/git/ref/heads/{branch}",
                                            headers=gh_headers)
                ref.raise_for_status()
                head = ref.json()["object"]["sha"]
                stale = []
                ls = await http_client.get(f"{GH}/repos/{out_repo}/contents/{_patch_dir}",
                                           headers=gh_headers, params={"ref": head})
                if ls.status_code == 200 and isinstance(ls.json(), list):
                    stale = [f"{_patch_dir}/{e['name']}" for e in ls.json()
                             if e.get("type") == "file" and _stale_re.match(e.get("name") or "")
                             and f"{_patch_dir}/{e['name']}" not in files_to_commit]
                elif ls.status_code != 404:
                    print(f"[patch] WARN: could not list {_patch_dir} for old patches "
                          f"(HTTP {ls.status_code}); none removed", flush=True)
                tree_entries = ([{"path": p, "mode": "100644", "type": "blob", "content": body}
                                 for p, body in files_to_commit.items()]
                                + [{"path": p, "mode": "100644", "type": "blob", "sha": None}
                                   for p in stale])
                cm = await http_client.get(f"{GH}/repos/{out_repo}/git/commits/{head}",
                                           headers=gh_headers)
                cm.raise_for_status()
                tr = await http_client.post(f"{GH}/repos/{out_repo}/git/trees", headers=gh_headers,
                                            json={"base_tree": cm.json()["tree"]["sha"],
                                                  "tree": tree_entries})
                if tr.status_code not in (200, 201):
                    raise RuntimeError(f"create tree: HTTP {tr.status_code} {tr.text[:300]}")
                nc = await http_client.post(f"{GH}/repos/{out_repo}/git/commits", headers=gh_headers,
                                            json={"message": message, "tree": tr.json()["sha"],
                                                  "parents": [head]})
                if nc.status_code not in (200, 201):
                    raise RuntimeError(f"create commit: HTTP {nc.status_code} {nc.text[:300]}")
                up = await http_client.patch(f"{GH}/repos/{out_repo}/git/refs/heads/{branch}",
                                             headers=gh_headers,
                                             json={"sha": nc.json()["sha"], "force": False})
                if up.status_code == 200:
                    commit_sha = nc.json()["sha"]
                    break
                if up.status_code in (409, 422) and attempt < 4:
                    # The branch moved under us; rebuild on the new head.
                    await _asyncio.sleep(0.5 * (2 ** attempt))
                    continue
                raise RuntimeError(f"update ref: HTTP {up.status_code} {up.text[:300]}")
            except Exception as e:
                commit_err = f"{type(e).__name__}: {e}"
                if attempt < 4:
                    await _asyncio.sleep(0.5 * (2 ** attempt))
                    continue
        if commit_sha:
            print(f"[patch] committed {len(files_to_commit)} file(s) to {out_repo}@{branch} "
                  f"({commit_sha[:7]}): {len(patch_files)} patch(es); re-linked "
                  f"{', '.join(relinked) or 'nothing'}"
                  + (f"; removed {len(stale)} patch(es) from earlier runs: "
                     f"{', '.join(p.rsplit('/', 1)[-1] for p in stale)}" if stale else ""),
                  flush=True)
        else:
            print(f"[patch] ERROR: commit failed ({commit_err}); patches are in CouchDB "
                  f"patches:{directory}", flush=True)

        summary = {"findings": len(results), "patches": len(patch_files),
                   "disputed": len(disputed), **counts}
        print(f"[patch] summary: {json.dumps(summary)}", flush=True)

        return {"outputText": json.dumps({
            "summary": summary,
            "committed": bool(commit_sha),
            "commit": commit_sha,
            "commit_error": commit_err,
            "cross_reference_pushed": bool(commit_sha and xref_md),
            "files": sorted(files_to_commit) if commit_sha else [],
            "index": f"{directory}/_proposed_patches.md",
            "results": [{k: r.get(k) for k in ("finding_id", "status", "reason", "summary",
                                               "overlaps")}
                        | {"review": (r.get("review") or {}).get("verdict"),
                           "patch": _rel(r["finding_id"]) if str(r["status"]).startswith("proposed") else None}
                        for r in results],
        }, default=str)}

    except Exception as e:
        import json as _json
        import traceback as _tb
        print(f"\n!!! asvs_propose_patches FATAL: {type(e).__name__}: {e}\n{_tb.format_exc()}",
              flush=True)
        return {"outputText": _json.dumps({
            "error": f"{type(e).__name__}: {str(e) or '(no message)'}"})}
    finally:
        try:
            await http_client.aclose()
        except Exception:
            pass