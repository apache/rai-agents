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

# asvs_security_profile
#
# STEP 1.5 agent: synthesize the project's Security Profile ONCE, EARLY, so the
# analysis agents (discover/bundle/audit) and the relevance filter all read the
# SAME concise profile instead of each re-deriving it (or, as before, the filter
# building it dead-last where it could not inform analysis).
#
# This is the synthesize-once half of the parallel security-profiling pipeline.
# It MIRRORS the audit-guidance pipeline's shape but with one deliberate
# asymmetry: audit guidance is passed raw; security profiling is SYNTHESIZED
# here into a single document.
#
# Logic (doc discovery, _doc_priority tiers, securityModelUrl fetch, budget,
# PROFILE_PROMPT, reduce-and-retry synthesis, Sources section) is LIFTED VERBATIM
# from asvs_relevance_filter.py so behavior is identical -- this agent just runs
# it earlier and stores the result for reuse.
#
# OUTPUT:
#   - security_profile:{owner_repo}  ->  profile.md  (the synthesized profile,
#                                        including the "Security Profiling — Sources" section)
#                                    ->  profile.meta.json  (hash + source doc list)
#   - reports namespace              ->  _security_profile.md (so it lands in the final report)
#
# The relevance filter reads security_profile:{owner_repo}/profile.md FIRST and
# only falls back to building it itself if that namespace is empty (standalone
# invokes, or if this step was skipped).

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
        import hashlib
        import fnmatch

        # ─── parse inputText (multiline key:value) ───────────────────
        input_text = input_dict.get("inputText", "") or ""
        fields = {}
        for line in input_text.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            k, _, v = line.partition(":")
            fields[k.strip().lower()] = v.strip()

        owner_repo = fields.get("owner_repo") or fields.get("owner/repo") or ""
        source_namespace = fields.get("source_namespace") or ""
        reports_namespace = fields.get("reports_namespace") or ""
        output_directory = fields.get("output_directory") or ""
        source_id = fields.get("source_id") or owner_repo or "unknown"
        pat = fields.get("pat") or fields.get("github_token") or ""
        security_model_url = (
            fields.get("security_model_url")
            or fields.get("securitymodelurl")
            or fields.get("security_profile_url")
            or fields.get("securityprofileurl")
            or fields.get("threat_model_url")
            or ""
        )

        if not source_namespace:
            return {"outputText": "Error: source_namespace is required"}
        if not output_directory:
            output_directory = (reports_namespace.split(":", 1)[-1]
                                if reports_namespace else (owner_repo or "unknown"))

        owner_repo_root = "/".join(owner_repo.split("/", 2)[:2]) if owner_repo else ""

        print(f"[secprofile] owner_repo={owner_repo} (root={owner_repo_root})")
        print(f"[secprofile] source_namespace={source_namespace}")
        print(f"[secprofile] security_model_url={security_model_url or '(none)'}")

        # =============================================================
        # Tier configuration (env-driven; NO fallback defaults)
        # Mirrors the filter: MEDIUM tier + the PROFILE call-site override.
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

        AGENT_NAME = "asvs_security_profile"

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
                    + "\n\nConfig lives in env, not code. Set these as env_vars on "
                    "the orchestrator agent (inherited via the call chain), or on "
                    "this agent directly if invoking standalone.\n"
                    "Reference: agents/env/asvs_orchestrate.env"
                )
            return resolved, extras

        def _make_tier(resolved):
            def tier(name, **overrides):
                cfg = resolved[name]
                params = {"max_tokens": cfg["max_tokens"]}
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

        _resolved, _extras = _load_tiers(
            ("MEDIUM",),
            ("ASVS_FILTER_PROFILE_MAX_TOKENS", "ASVS_FILTER_PROFILE_REASONING",
             "ASVS_FILTER_PROFILE_TIMEOUT"),
        )
        tier = _make_tier(_resolved)
        PROFILE = tier("MEDIUM",
                       max_tokens=int(_extras["ASVS_FILTER_PROFILE_MAX_TOKENS"]),
                       reasoning_effort=_extras["ASVS_FILTER_PROFILE_REASONING"],
                       timeout=int(_extras["ASVS_FILTER_PROFILE_TIMEOUT"]))

        source_ns = data_store.use_namespace(source_namespace)
        profile_out_ns_name = f"security_profile:{owner_repo_root or output_directory}"
        profile_out_ns = data_store.use_namespace(profile_out_ns_name)
        cache_ns = data_store.use_namespace(
            f"security-profile-cache:{owner_repo_root or output_directory}")

        # =============================================================
        # GitHub fetch helper (lifted from filter)
        # =============================================================
        async def _fetch_github_file(owner_repo_norm, path):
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
                print(f"[secprofile]   GitHub fetch {path}: HTTP {resp.status_code}")
                return None
            except Exception as e:
                print(f"[secprofile]   GitHub fetch {path} failed: {e}")
                return None

        # =============================================================
        # Doc discovery patterns (lifted verbatim from filter)
        # =============================================================
        SOURCE_DOC_PATTERNS = [
            "security.md", "security.rst", "security.txt", "security",
            "*/security.md", "*/security.rst", "*/security.txt", "*/security",
            "agents.md", "agents.rst", "*/agents.md", "*/agents.rst",
            "threatmodel.md", "threatmodel.rst", "threat_model.md", "threat_model.rst",
            "threat-model.md", "threat-model.rst",
            "threat-modeling.md", "threat-modeling.rst",
            "*/threatmodel.md", "*/threatmodel.rst",
            "*/threat_model.md", "*/threat_model.rst",
            "*/threat-model.md", "*/threat-model.rst",
            "*/threat-modeling.md", "*/threat-modeling.rst",
            "security-policy.md", "security-policy.rst",
            "*/security-policy.md", "*/security-policy.rst",
            "security.txt", ".well-known/security.txt", "*/.well-known/security.txt",
            "docs/security/*.md", "docs/security/*.rst",
            "docs/security/**/*.md", "docs/security/**/*.rst",
            "*/docs/security/*.md", "*/docs/security/*.rst",
            "*/docs/security/**/*.md", "*/docs/security/**/*.rst",
            "*.security.md", "*/*.security.md",
            "docs/*security*.rst", "docs/*security*.md",
            "*/docs/*security*.rst", "*/docs/*security*.md",
            "security.adoc", "*/security.adoc",
            "agents.adoc", "*/agents.adoc",
            "security-model.adoc", "*/security-model.adoc",
            "security-model.md", "*/security-model.md",
            "security-model.rst", "*/security-model.rst",
            "security_model.md", "*/security_model.md",
            "security_model.rst", "*/security_model.rst",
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
            "**/pages/*security*.adoc", "**/pages/*threat*.adoc",
            "**/modules/**/pages/*security*.adoc",
            "**/modules/**/pages/*threat*.adoc",
        ]
        EXCLUDED_DOC_EXTENSIONS = (
            ".py", ".pyc", ".pyi",
            ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
            ".go", ".rs", ".java", ".kt", ".scala",
            ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
            ".rb", ".php", ".swift", ".cs",
            ".yaml", ".yml", ".toml", ".ini", ".cfg",
            ".lock", ".json",
        )
        REPO_ROOT_PATHS = [
            "SECURITY.md", "SECURITY.rst", "SECURITY",
            "AGENTS.md", "AGENTS.rst",
            "THREATMODEL.md", "THREAT_MODEL.md",
            ".github/SECURITY.md", "docs/SECURITY.md",
        ]

        # A file named as the project's security model is its stated
        # authority, the same as one passed in security_model_url. A
        # docs/security-model.md used to land in tier 4 ("other"), beside the
        # user guides, because only "security_model" with an underscore was
        # recognized.
        _MODEL_NAMES = {f"{stem}.{ext}" for stem in ("security-model", "security_model")
                        for ext in ("md", "rst", "adoc", "txt")}

        def _doc_priority(key):
            basename = key.rsplit("/", 1)[-1].lower()
            full = key.lower()
            if basename in _MODEL_NAMES:
                return 0
            # AGENTS.md is instructions for coding assistants: build steps,
            # style, sometimes a security rule or two. Never a policy, so it
            # ranks below the security-adjacent docs, not beside SECURITY.md.
            if basename in ("agents.md", "agents.rst", "agents.adoc"):
                return 4
            if basename in (
                "security.md", "security.rst", "security",
                "security.txt", "security-policy.md", "security-policy.rst",
                "threatmodel.md", "threat_model.md", "threat-model.md",
                "threat-modeling.md",
            ):
                return 1
            if ("security_model" in full or "security-model" in full or "threatmodel" in full
                    or "threat_model" in full or "threat-model" in full):
                return 2
            # Inside a folder named for security, or about handling vulnerabilities.
            if (any("security" in d for d in full.split("/")[:-1])
                    or "vulnerab" in basename):
                return 2
            if any(t in full for t in (
                "secret", "auth", "permission", "audit_log", "fernet",
                "vulnerabilit", "releasing_security", "sbom",
            )):
                return 3
            return 4

        # =============================================================
        # Gather candidate docs (source ns + repo-root GitHub + securityModelUrl)
        # NOTE: audit_guidance is deliberately NOT gathered here — profiling and
        # guidance are separate pipelines.
        # =============================================================
        try:
            source_all = source_ns.get_all() or {}
            source_keys = list(source_all.keys())
        except Exception as e:
            print(f"[secprofile] WARN: could not list source namespace: {e}")
            source_all = {}
            source_keys = []

        candidate_keys = []
        for key in source_keys:
            kl = key.lower()
            if kl.endswith(EXCLUDED_DOC_EXTENSIONS):
                continue
            for pattern in SOURCE_DOC_PATTERNS:
                if fnmatch.fnmatch(kl, pattern.lower()):
                    candidate_keys.append(key)
                    break
        # Documents kept in a folder named for security (vllm-project/vllm's
        # .agents/skills/review-vllm-security/, whose failure-mode files say
        # what the project treats as a defect), and documents named for
        # vulnerabilities (vLLM's docs/contributing/vulnerability_management.md).
        # The patterns above only catch a few fixed folder names.
        _DOC_EXTS = (".md", ".rst", ".adoc", ".txt")
        _TEST_DIRS = ("test", "tests", "testing", "e2e", "fixtures")
        for key in source_keys:
            kl = key.lower()
            if not kl.endswith(_DOC_EXTS):
                continue
            _dirs = kl.split("/")[:-1]
            if any(d in _TEST_DIRS or d.endswith("_tests") for d in _dirs):
                continue
            if (any("security" in d for d in _dirs)
                    or "vulnerab" in kl.rsplit("/", 1)[-1]):
                candidate_keys.append(key)
        candidate_keys = sorted(set(candidate_keys))
        print(f"[secprofile] discovered {len(candidate_keys)} candidate docs in source namespace")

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
            _n_terms = sum(1 for _t in _SEC_TERMS if _t in _low)
            if _n_terms >= 4:
                _project_docs.append((_n_terms, len(_txt), _k))
        # At most three, those covering the most security topics. A long doc
        # mentions four of them in passing: on vLLM, LoRA, preload and
        # nightly-build pages qualified; on one repo, nine Terraform resource
        # references.
        _PROJECT_DOC_MAX = 3
        _project_docs.sort(key=lambda t: (-t[0], t[1], t[2]))
        if len(_project_docs) > _PROJECT_DOC_MAX:
            print(f"[secprofile] {len(_project_docs)} project docs qualify; keeping the "
                  f"{_PROJECT_DOC_MAX} that cover the most security topics", flush=True)
        _project_docs = [k for _n, _l, k in _project_docs[:_PROJECT_DOC_MAX]]
        # Only the repo's own AGENTS.md (at the root or in .github/) counts.
        # Big repos keep one per directory: a 17k-file gateway has nearly a
        # hundred, each about one crate or test suite, and at tier 1 they
        # filled the profile's budget ahead of everything else. A nested one
        # stays only if it reads as security documentation (six distinct
        # security topics, stricter than for project docs because there can be
        # a hundred of these), and never under tests or docs.
        def _is_agents_file(k):
            return k.lower().rsplit("/", 1)[-1] in ("agents.md", "agents.rst", "agents.adoc")

        def _keep_agents_file(k):
            kl = k.lower()
            if "/" not in kl or kl.startswith(".github/"):
                return True
            if any(p in ("test", "tests", "testing", "e2e", "docs") or p.endswith("_tests")
                   for p in kl.split("/")[:-1]):
                return False
            raw = source_all.get(k)
            txt = (raw if isinstance(raw, str) else json.dumps(raw) if raw is not None else "").lower()
            return sum(1 for t in _SEC_TERMS if t in txt) >= 6

        _agents_all = [k for k in candidate_keys if _is_agents_file(k)]
        _agents_drop = [k for k in _agents_all if not _keep_agents_file(k)]
        if _agents_drop:
            candidate_keys = [k for k in candidate_keys if k not in set(_agents_drop)]
            print(f"[secprofile] left out {len(_agents_drop)} of {len(_agents_all)} AGENTS.md file(s): "
                  f"nested ones that aren't about security", flush=True)

        if _project_docs:
            candidate_keys = sorted(set(candidate_keys) | set(_project_docs))
            print(f"[secprofile] + {len(_project_docs)} project doc(s) describing security behaviour: "
                  f"{', '.join(sorted(_project_docs)[:12])}"
                  + (" ..." if len(_project_docs) > 12 else ""))

        PER_DOC_CHAR_CAP = 30000
        # The project's own security model and policy (tiers 0 and 1) may run
        # longer: vLLM's Security Guide is 51,737 characters, and at 30,000 the
        # profile lost its Ray trust model, multi-tenant and side-channel
        # sections. About 15k tokens; the budget below still applies.
        TOP_DOC_CHAR_CAP = 60000
        TOTAL_CHAR_BUDGET = 120000

        all_candidates = []  # (priority, label, key, content)

        for key in candidate_keys:
            raw = source_all.get(key)
            if raw is None:
                continue
            if isinstance(raw, dict):
                content = raw.get("report") or raw.get("content") or raw.get("body") or json.dumps(raw)
            else:
                content = raw if isinstance(raw, str) else str(raw)
            if not content or len(content) < 200:
                continue
            all_candidates.append((_doc_priority(key), f"source::{key}", key, content))

        github_root_hits = 0
        if owner_repo_root:
            already_have_basenames = {k.rsplit("/", 1)[-1].lower() for k in candidate_keys}
            for rp in REPO_ROOT_PATHS:
                if rp.rsplit("/", 1)[-1].lower() in already_have_basenames:
                    continue
                content = await _fetch_github_file(owner_repo_root, rp)
                if not content or len(content) < 200:
                    continue
                all_candidates.append(
                    (_doc_priority(rp), f"github://{owner_repo_root}/{rp}", rp, content))
                github_root_hits += 1
        print(f"[secprofile] fetched {github_root_hits} repo-root docs from GitHub")

        # Explicit securityModelUrl — priority 0 (highest authority)
        if security_model_url:
            _sm_url = security_model_url.strip()
            _sm_name = _sm_url.rsplit("/", 1)[-1] or "security-model"
            _sm_content = None
            if not _sm_url.lower().startswith(("http://", "https://")):
                _sm_path = _sm_url.lstrip("/")
                _sm_content = source_all.get(_sm_path)
                if not _sm_content and owner_repo_root:
                    _sm_content = await _fetch_github_file(owner_repo_root, _sm_path)
                _sm_origin = f"explicit://{_sm_path}"
            else:
                _raw = _sm_url
                if "github.com" in _raw and "/blob/" in _raw:
                    _raw = (_raw.replace("github.com", "raw.githubusercontent.com")
                                .replace("/blob/", "/", 1))
                try:
                    _resp = await http_client.get(_raw, timeout=30.0, follow_redirects=True)
                    if _resp.status_code == 200:
                        _sm_content = _resp.text
                    else:
                        print(f"[secprofile] WARN: security_model_url fetch returned "
                              f"HTTP {_resp.status_code}: {_raw}")
                except Exception as e:
                    print(f"[secprofile] WARN: security_model_url fetch failed: "
                          f"{type(e).__name__}: {e}")
                _sm_origin = _raw
            if _sm_content and len(_sm_content) >= 200:
                all_candidates.append((0, _sm_origin, _sm_name, _sm_content))
                print(f"[secprofile] security_model_url: loaded {_sm_name} "
                      f"({len(_sm_content)} chars) as tier-0 authority")
            else:
                print(f"[secprofile] WARNING: security_model_url supplied but could "
                      f"not be loaded ({_sm_url}). Profile built WITHOUT it.")

        # ─── priority + budget ─────────────────────────────────────────
        all_candidates.sort(key=lambda c: (c[0], len(c[3]), c[2].lower()))
        policy_docs = {}
        included_summary = []   # (priority, label, key, chars)
        skipped_for_budget = []
        total_chars = 0
        for priority, label, key, content in all_candidates:
            capped = content[:(TOP_DOC_CHAR_CAP if priority <= 1 else PER_DOC_CHAR_CAP)]
            if total_chars + len(capped) > TOTAL_CHAR_BUDGET:
                skipped_for_budget.append((priority, label, key, len(capped)))
                continue
            policy_docs[label] = capped
            included_summary.append((priority, label, key, len(capped)))
            total_chars += len(capped)

        print(f"[secprofile] policy docs assembled: {len(policy_docs)} files, "
              f"{total_chars} chars")

        # =============================================================
        # Build the Sources section (profiling-only; guidance is separate)
        # =============================================================
        def _build_sources_section(profile_hash):
            _prio_label = {0: "authority (security model)", 1: "repo policy",
                           2: "threat model", 3: "security-adjacent", 4: "other"}
            def _src_kind(label, prio):
                if label.startswith("explicit://") or label.startswith("linked-from"):
                    return "explicit security model (securityModelUrl)"
                if prio == 0:
                    return "explicit security model"
                return "repo-discovered policy doc"
            _inc = "\n".join(
                f"- **{_src_kind(lbl, p)}**, tier {p} ({_prio_label.get(p, 'other')}), "
                f"{sz:,} chars: `{k}`"
                for p, lbl, k, sz in sorted(included_summary)
            ) or "_(no security-policy documents found — profile has no project-specific authority)_"
            _skp = "\n".join(
                f"- tier {p}, {sz:,} chars: `{k}`"
                for p, lbl, k, sz in sorted(skipped_for_budget)
            )
            sec = (
                "## Security Profiling — Sources\n\n"
                f"This profile was synthesized from **{len(policy_docs)} "
                f"security-policy document(s)**. Profile hash: `{profile_hash}`. "
                "(Audit guidance is a separate input and is not part of the "
                "security authority.)\n\n"
                "Security-profiling documents, in priority order (explicit "
                "security model = highest authority, then repo-discovered policy "
                "docs):\n\n"
                f"{_inc}\n\n"
            )
            if _skp:
                sec += ("Security-policy documents found but excluded for size "
                        f"budget:\n\n{_skp}\n\n")
            sec += "---\n\n"
            return sec

        # =============================================================
        # Synthesis (PROFILE_PROMPT + reduce-and-retry, lifted from filter)
        # =============================================================
        if not policy_docs:
            print("[secprofile] no policy docs found — writing empty profile")
            profile_hash = "empty"
            profile = (
                "# Project Security Profile\n\n"
                "*No security-policy documents discovered. The relevance filter "
                "has no project-specific authority and treats all findings as "
                "in-scope.*\n\n"
                + _build_sources_section(profile_hash)
            )
        else:
            # Tiers are part of the key: the same documents ranked differently
            # make a different profile.
            docs_blob = json.dumps({"docs": policy_docs,
                                    "tiers": sorted([k, p] for p, k, _key, _sz in included_summary)},
                                   sort_keys=True)
            profile_hash = hashlib.sha256(docs_blob.encode("utf-8")).hexdigest()[:16]
            profile_cache_key = f"profile:{profile_hash}"

            cached_profile = None
            try:
                cached_profile = cache_ns.get(profile_cache_key)
            except Exception:
                cached_profile = None

            if cached_profile and isinstance(cached_profile, str) and len(cached_profile) > 100:
                print(f"[secprofile] profile cache hit ({profile_hash})")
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
                    "This profile will be used both to FOCUS the security analysis and by an "
                    "audit-triage step that decides which findings to keep, drop, or "
                    "reclassify. Be precise — quote document references verbatim where "
                    "possible. Do NOT invent or extrapolate; only include things the docs "
                    "actually state.\n\n"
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
                    "If the project documents its own severity scale or remediation "
                    "timeframes, summarize. Otherwise omit this section.\n\n"
                    "---\n\nSource documents:\n\n"
                )

                async def _attempt_synthesis(docs_subset, attempt_label):
                    docs_section = "\n\n---\n\n".join(
                        f"### Document: {path}\n\n{content}"
                        for path, content in docs_subset.items()
                    )
                    prompt_chars = len(PROFILE_PROMPT) + len(docs_section)
                    print(f"[secprofile] synthesis {attempt_label}: "
                          f"{len(docs_subset)} docs, {prompt_chars} chars total")
                    result, _ = await call_llm(
                        provider=PROFILE["provider"], model=PROFILE["model"],
                        messages=[{"role": "user", "content": PROFILE_PROMPT + docs_section}],
                        parameters=PROFILE["params"], timeout=PROFILE["timeout"], **_stream_kw(PROFILE))
                    return result

                profile = None
                last_error = None
                last_traceback = ""
                attempts_tried = []
                try:
                    profile = await _attempt_synthesis(policy_docs, "attempt 1 (full)")
                    attempts_tried.append(("attempt 1 (full)", len(policy_docs), "ok"))
                except Exception as e:
                    import traceback as _tb
                    last_error = e
                    last_traceback = _tb.format_exc()
                    attempts_tried.append(("attempt 1 (full)", len(policy_docs),
                                           f"{type(e).__name__}: {str(e) or '(no message)'}"))
                    print(f"[secprofile] attempt 1 FAILED: {type(e).__name__}: {e}")
                    print(last_traceback)

                if not profile or len(profile) < 100:
                    reduced = {
                        label: content
                        for label, content in policy_docs.items()
                        if any((pri, key) for pri, _lbl, key, _ in included_summary
                               if pri <= 2 and label.endswith(key))
                    }
                    if not reduced:
                        items = sorted(policy_docs.items(), key=lambda kv: len(kv[1]))
                        keep = max(1, len(items) // 2)
                        reduced = dict(items[:keep])
                    if reduced and reduced != policy_docs:
                        try:
                            profile = await _attempt_synthesis(
                                reduced, f"attempt 2 (reduced to {len(reduced)})")
                            attempts_tried.append(("attempt 2 (reduced)", len(reduced), "ok"))
                            last_error = None
                        except Exception as e:
                            import traceback as _tb
                            last_error = e
                            last_traceback = _tb.format_exc()
                            attempts_tried.append((f"attempt 2 (reduced to {len(reduced)})",
                                                   len(reduced),
                                                   f"{type(e).__name__}: {str(e) or '(no message)'}"))
                            print(f"[secprofile] attempt 2 FAILED: {type(e).__name__}: {e}")

                if profile and len(profile) > 100:
                    _sources_section = _build_sources_section(profile_hash)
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
                        print(f"[secprofile] WARN: profile cache write failed: {e}")
                    print(f"[secprofile] profile synthesized ({len(profile)} chars)")
                else:
                    # Self-describing failure profile (still lists sources).
                    err_type = type(last_error).__name__ if last_error else "EmptyResult"
                    err_msg = (str(last_error) or "(no message)")[:800] if last_error else "synthesis returned empty"
                    attempt_lines = "\n".join(
                        f"- {label}: {n} docs → {status}"
                        for label, n, status in attempts_tried) or "- (none)"
                    profile = (
                        "# Project Security Profile\n\n"
                        "*Profile generation failed. The relevance filter will operate "
                        "without project-specific authority for this run (no findings "
                        "dropped on profile grounds).*\n\n"
                        + _build_sources_section(profile_hash)
                        + f"## Failure details\n\n- **Error:** `{err_type}: {err_msg}`\n\n"
                        + f"## Attempts\n\n{attempt_lines}\n"
                    )

        # =============================================================
        # The security model's own "not a vulnerability" sections, word for
        # word. The synthesized profile is a few thousand characters drawn
        # from every policy doc, and it drops lines that decide whether a
        # finding is real: it has left out whole classes of issue a project
        # says are not vulnerabilities, and findings the PMC had ruled out
        # on those grounds came back. Only tier-0 documents (security_model_url, or a
        # file named security-model.*) are quoted, up to 8,000 characters.
        # =============================================================
        _VERBATIM_RX = re.compile(
            r"not (a )?vulnerab|non-?goals|out of scope|not in scope|judging a report|"
            r"known non-issues|what (is|isn't|is not) (a )?(security )?(issue|bug|vulnerab)",
            re.I)

        def _verbatim_sections(text):
            lines = text.splitlines()
            heads = []
            for i, ln in enumerate(lines):
                m = (re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", ln)
                     or re.match(r"^(={1,6})\s+(.+?)\s*$", ln))
                if m:
                    heads.append((i, len(m.group(1)), m.group(2).strip()))
            out = []
            for n, (i, lvl, title) in enumerate(heads):
                if not _VERBATIM_RX.search(title):
                    continue
                end = len(lines)
                for j, l2, _t in heads[n + 1:]:
                    if l2 <= lvl:
                        end = j
                        break
                body = "\n".join(lines[i + 1:end]).strip()
                if body:
                    out.append((title, body))
            return out

        _verbatim = ""
        if profile and "*Profile generation failed." not in profile:
            for p, lbl, key, _sz in sorted(included_summary):
                if p != 0:
                    continue
                for title, body in _verbatim_sections(policy_docs.get(lbl, "")):
                    block = (f"### {title} (verbatim from `{key}`)\n\n{body}\n\n")
                    if len(_verbatim) + len(block) > 8000:
                        break
                    _verbatim += block
        if _verbatim:
            profile = (profile.rstrip() + "\n\n## From the project's security model, "
                       "word for word\n\nThese sections are quoted, not summarized. "
                       "Where they say something is not a vulnerability, that is the "
                       "project's decision.\n\n" + _verbatim)
            print(f"[secprofile] quoted {len(_verbatim):,} chars of the security model's "
                  f"not-a-vulnerability sections", flush=True)

        # =============================================================
        # Store outputs: the profile namespace (for downstream reuse) + meta,
        # AND the reports namespace copy (so it lands in the final report).
        # =============================================================
        meta = {
            "profile_hash": profile_hash,
            "source_count": len(policy_docs),
            "sources": [
                {"tier": p, "label": lbl, "key": k, "chars": sz}
                for p, lbl, k, sz in sorted(included_summary)
            ],
            "skipped_for_budget": [
                {"tier": p, "key": k, "chars": sz}
                for p, _lbl, k, sz in sorted(skipped_for_budget)
            ],
            "security_model_url": security_model_url or None,
        }
        try:
            profile_out_ns.set("profile.md", profile)
            profile_out_ns.set("profile.meta.json", json.dumps(meta))
            print(f"[secprofile] wrote profile.md + profile.meta.json to "
                  f"{profile_out_ns_name}")
        except Exception as e:
            print(f"[secprofile] ERROR: could not write profile namespace: {e}")

        # A copy in memory (ASVS_MEMORY), superseding this repo's last one.
        # Not a failed profile: that says nothing about the project.
        if owner_repo_root and "*Profile generation failed." not in profile:
            await _remember(
                origin=f"asvs:security-profile:{owner_repo_root}",
                summary=(f"Security profile of {owner_repo_root}: what the project "
                         f"treats as a vulnerability, and how it takes reports"),
                title=f"Security profile: {owner_repo_root}",
                body=profile,
                kind="convention",
                source=[f"https://github.com/{owner_repo_root}"]
                       + ([security_model_url] if security_model_url else []),
                model=PROFILE["model"],
                replace=True,
            )

        # Reports-namespace copy so it appears alongside the other _*.md artifacts.
        if reports_namespace:
            try:
                rep_ns = data_store.use_namespace(reports_namespace)
                rep_ns.set("_security_profile.md", profile)
                print(f"[secprofile] wrote _security_profile.md to {reports_namespace}")
            except Exception as e:
                print(f"[secprofile] WARN: could not write _security_profile.md "
                      f"to reports namespace: {e}")

        # Return a compact source summary the orchestrator can drop into metadata.yml.
        _src_keys = [k for _p, _lbl, k, _sz in sorted(included_summary)]
        return {
            "outputText": (
                f"Security profile synthesized.\n"
                f"profile_hash: {profile_hash}\n"
                f"source_count: {len(policy_docs)}\n"
                f"security_profile_namespace: {profile_out_ns_name}\n"
                f"security_profile_sources: [{', '.join(_src_keys)}]\n"
            ),
        }
    except Exception as e:
        import traceback as _tb
        err_type = type(e).__name__
        err_msg = str(e) or "(no message)"
        print(f"\n!!! asvs_security_profile FATAL: {err_type}: {err_msg}", flush=True)
        print(_tb.format_exc(), flush=True)
        return {"outputText": f"Error: asvs_security_profile raised {err_type}: {err_msg}"}
    finally:
        try:
            await http_client.aclose()
        except Exception:
            pass
