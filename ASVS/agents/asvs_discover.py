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

# asvs_discover
#
# Scans a downloaded codebase, classifies its security architecture, and
# generates an audit plan: passes (groups of ASVS sections sharing a file
# scope), domain groupings, and false-positive guidance.
#
# Improvements over original:
#   - Steps 3 (security domains) and 4 (false positive guidance) both depend
#     only on the Step 2 architecture output. They are independent of each
#     other but were called sequentially. Now run in parallel via
#     asyncio.gather, saving ~1-2 minutes per repo.
#   - Same I/O contract — drop-in replacement.
#
# Note: discovery is only ~0.5% of pipeline wall-clock. Bigger wins live in
# asvs_audit / asvs_bundle and the orchestrator.

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx

async def run(input_dict, tools):
    mcpc = { url : RemoteMCPClient(remote_url = url) for url in tools.keys() }
    http_client = httpx.AsyncClient()
    try:
        import json
        import os
        import re

        # =============================================================
        # TOKEN ACCOUNTING -- count with the tokenizer that will serve
        # =============================================================
        # count_tokens() / count_message_tokens() route to
        # litellm.token_counter(model=f"{provider}/{model}"). litellm has no
        # tokenizer for the self-hosted models, so it falls back to OpenAI's
        # cl100k_base -- measured here, llmao/qwen3.8-27b, llmao/gemma4-26b
        # and openai/gpt-4 return IDENTICAL counts for the same text. Every
        # pre-flight check in this agent was therefore sized against a
        # tokenizer that is not the one serving the request, and the error it
        # produces arrives from the server, after the prompt is built.
        #
        # The divergence that matters is digits. cl100k encodes a run of n
        # digits as ceil(n/3) tokens -- measured exact for n=1..15. Qwen3 and
        # Llama-3 pre-tokenizers split the run into n single-digit tokens.
        # Measured undercount on realistic content:
        #
        #   f64 constant tables      3,440 -> 6,320   1.84x
        #   u64 / hex constants      3,520 -> 6,640   1.89x
        #   assert_eq! expected      2,343 -> 3,540   1.51x
        #   plain Rust code          1,647 -> 1,640   1.00x
        #   path lists, prose              unchanged  1.00x
        #
        # On a Rust project -- constant tables and expected-value
        # asserts almost end to end -- a HEAVY batch counted at ~60k is really
        # ~99k. It clears the 0.80 prompt ceiling and vLLM then refuses it:
        # "your prompt contains at least 99073 input tokens, for a total of at
        # least 131073" (run 451bc73, 2026-10-29). Nothing in the pipeline
        # could have seen that coming, because the pipeline was measuring in
        # the wrong units.
        #
        # So add back exactly what the digit split costs: per digit run,
        # n - ceil(n/3). That is derived from the two pre-tokenizers, not
        # tuned -- 0.0% error on the tables above, +1.2% on hex -- and it is
        # free on text with no digits, so ordinary source is not taxed by a
        # blanket safety factor.
        #
        # ASVS_TOKEN_SAFETY_FACTOR (default 1.05) covers the residual: the
        # rest of Qwen's BPE is not cl100k, and that part is NOT measured
        # here -- the real tokenizer needs a HuggingFace download the agent
        # host does not have. If a prompt still overflows, this is the knob.
        #
        # ASVS_TOKEN_EXACT_PROVIDERS names the providers litellm genuinely
        # tokenizes; those get the raw count, untouched. Declared, not
        # inferred from the model name: a name cannot tell you what tokenizer
        # a gateway uses, which is the mistake _supports_prompt_caching made
        # ("claude" in model.lower()) and the reason every self-hosted
        # cache_prefix was silently discarded for months.
        _TOKEN_EXACT_PROVIDERS = set(
            p.strip().lower()
            for p in os.environ.get(
                "ASVS_TOKEN_EXACT_PROVIDERS",
                "anthropic,bedrock,bedrock-mythos,bedrock_mantle,openai,azure"
            ).split(",")
            if p.strip()
        )
        try:
            _TOKEN_SAFETY_FACTOR = float(
                os.environ.get("ASVS_TOKEN_SAFETY_FACTOR", "1.05"))
        except (TypeError, ValueError):
            _TOKEN_SAFETY_FACTOR = 1.05
        if _TOKEN_SAFETY_FACTOR < 1.0:
            _TOKEN_SAFETY_FACTOR = 1.0
        _DIGIT_RUN = re.compile(r"\d+")

        def _digit_split_cost(text):
            """Tokens a digit-splitting pre-tokenizer adds over cl100k.

            cl100k: ceil(n/3) tokens for an n-digit run. Qwen3/Llama-3: n.
            """
            total = 0
            for _m in _DIGIT_RUN.finditer(text):
                _n = len(_m.group(0))
                total += _n - -(-_n // 3)      # n - ceil(n/3)
            return total

        def _tokenizer_is_exact(provider):
            return str(provider or "").lower() in _TOKEN_EXACT_PROVIDERS

        def est_tokens(text, provider, model):
            """count_tokens, corrected for the serving tokenizer.

            Use this for anything that decides how much to send. The raw
            count_tokens is still right for reporting what a provider billed.
            """
            _raw = count_tokens(text, provider, model)
            if _tokenizer_is_exact(provider):
                return _raw
            return int((_raw + _digit_split_cost(str(text))) * _safety_factor(provider))

        def _message_text(messages):
            """Concatenate the text a messages list carries, string or blocks."""
            _parts = []
            for _msg in messages or []:
                _c = _msg.get("content") if isinstance(_msg, dict) else None
                if isinstance(_c, str):
                    _parts.append(_c)
                elif isinstance(_c, list):
                    for _b in _c:
                        if isinstance(_b, dict) and _b.get("type") == "text":
                            _parts.append(_b.get("text") or "")
            return "".join(_parts)

        def est_msg_tokens(messages, provider, model):
            """count_message_tokens, corrected for the serving tokenizer."""
            _raw = count_message_tokens(messages, provider, model)
            if _tokenizer_is_exact(provider):
                return _raw
            return int((_raw + _digit_split_cost(_message_text(messages)))
                       * _safety_factor(provider))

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

        def _first_json_object(s):
            """Return the first COMPLETE, balanced {...} object in s, or None.

            The model sometimes emits valid JSON and then keeps talking --
            'Let me recount and fix the domain assignments...' -- or wraps a
            second ```json block after the first. A greedy regex
            (r'\\{[\\s\\S]*\\}') spans from the first '{' to the LAST '}' in the
            whole response, swallowing that trailing prose and its braces, so
            json.loads then fails with 'Extra data'. That failure was being
            misreported as output-cap TRUNCATION when it is actually the
            opposite -- a complete object followed by extra text.

            Walk the string tracking string/escape state and brace depth, and
            return the substring of the first object that closes to depth 0.
            Trailing text after it is ignored.
            """
            start = s.find("{")
            if start == -1:
                return None
            depth = 0
            in_str = False
            esc = False
            for i in range(start, len(s)):
                c = s[i]
                if in_str:
                    if esc:
                        esc = False
                    elif c == "\\":
                        esc = True
                    elif c == '"':
                        in_str = False
                    continue
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        return s[start:i + 1]
            return None  # never closed -> genuinely truncated

        def _sanitize_json_text(s):
            """Repair common model JSON malformations that cause 'Expecting
            value' / 'Expecting property name' -- distinct from truncation.

            Weaker models (Gemma, esp. with thinking on) emit JSON that is
            structurally complete but locally invalid: trailing commas before
            } or ], Python literals (None/True/False/NaN/Infinity), // or #
            line comments, and stray control chars. json.loads rejects all of
            these with an 'Expecting value'-class error at the offending spot,
            and _repair_truncated_json can't help because nothing is truncated.
            This does a conservative, string-aware cleanup so the object parses.
            Returns the cleaned string (may be unchanged).
            """
            if not s:
                return s
            out = []
            in_str = False
            esc = False
            i = 0
            n = len(s)
            while i < n:
                c = s[i]
                if in_str:
                    out.append(c)
                    if esc:
                        esc = False
                    elif c == "\\":
                        esc = True
                    elif c == '"':
                        in_str = False
                    i += 1
                    continue
                if c == '"':
                    in_str = True
                    out.append(c)
                    i += 1
                    continue
                # strip // and # line comments (outside strings)
                if c == "/" and i + 1 < n and s[i + 1] == "/":
                    while i < n and s[i] != "\n":
                        i += 1
                    continue
                if c == "#":
                    while i < n and s[i] != "\n":
                        i += 1
                    continue
                out.append(c)
                i += 1
            cleaned = "".join(out)
            # Python literals -> JSON (outside strings only; use word boundaries)
            cleaned = re.sub(r'\bNone\b', 'null', cleaned)
            cleaned = re.sub(r'\bTrue\b', 'true', cleaned)
            cleaned = re.sub(r'\bFalse\b', 'false', cleaned)
            cleaned = re.sub(r'\b(NaN|Infinity|-Infinity)\b', 'null', cleaned)
            # trailing commas before } or ]
            cleaned = re.sub(r',(\s*[}\]])', r'\1', cleaned)
            return cleaned

        def _repair_truncated_json(s):
            """Best-effort repair of JSON truncated mid-structure (the model
            hit its output token cap). Walks the string tracking string/escape
            state and the bracket stack, drops any trailing partial token after
            the last complete element, and closes open strings/arrays/objects.
            Returns a repaired string or None if it can't form anything valid.
            Defined inside run() per the gofannon recompile convention (module-
            level helpers are not in scope when run() executes)."""
            if not s:
                return None
            stack = []
            in_str = False
            escaped = False
            last_safe = None  # index just after the last completed value/element
            for i, ch in enumerate(s):
                if in_str:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        in_str = False
                        last_safe = i + 1
                    continue
                if ch == '"':
                    in_str = True
                elif ch in "{[":
                    stack.append("}" if ch == "{" else "]")
                elif ch in "}]":
                    if stack:
                        stack.pop()
                    last_safe = i + 1
                elif ch in ",":
                    last_safe = i  # cut BEFORE a dangling comma
                elif ch.strip() == "" or ch.isdigit() or ch in "tfnaluersTFN.-+eE":
                    if ch in "0123456789}]\"":
                        last_safe = i + 1
            # Truncate to the last structurally-safe point, then close opens.
            if last_safe is None:
                return None
            head = s[:last_safe].rstrip().rstrip(",")
            # Recompute the open-bracket stack for the truncated head, since
            # last_safe may sit inside nested structure.
            stack2 = []
            in_str = False
            escaped = False
            for ch in head:
                if in_str:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        in_str = False
                    continue
                if ch == '"':
                    in_str = True
                elif ch in "{[":
                    stack2.append("}" if ch == "{" else "]")
                elif ch in "}]":
                    if stack2:
                        stack2.pop()
            if in_str:
                head += '"'
            head += "".join(reversed(stack2))
            return head

        input_namespace = input_dict.get("inputNamespace", "")

        # Security posture (parallel to audit guidance, SEPARATE): pre-synthesized
        # project security profile from Step 1.5. In discover it's used to FOCUS
        # domain generation/scoping on what matters for this project's stated
        # model -- context, never a reason to omit coverage.
        _sp_ns_in = (input_dict.get("security_profile_namespaces")
                     or input_dict.get("security_profile_namespace") or "").strip()
        security_posture_text = ""
        if _sp_ns_in:
            try:
                _sp_ns = data_store.use_namespace(_sp_ns_in)
                _pp = _sp_ns.get("profile.md")
                if _pp and isinstance(_pp, str) and len(_pp) > 100:
                    security_posture_text = _pp
                    print(f"[discover] loaded PROJECT SECURITY POSTURE from {_sp_ns_in} "
                          f"({len(_pp)} chars)", flush=True)
            except Exception as _e:
                print(f"[discover] could not load security posture ({_e}); continuing", flush=True)

        # ASVS level filtering — if set, exclude sections above this
        # level from discover's analysis so we don't waste a Sonnet call
        # classifying sections the audit phase will immediately throw
        # away. Same parsing rules the orchestrator uses for its own
        # post-discovery filter ("1" → "L1", lowercase OK, empty = no
        # filter / treat as L3).
        level = (input_dict.get("level") or "").strip().upper()
        if level and not level.startswith("L"):
            level = f"L{level}"
        LEVEL_ORDER = {"L1": 1, "L2": 2, "L3": 3}
        max_level_num = LEVEL_ORDER.get(level, 3)

        namespaces = [ns.strip() for ns in input_namespace.split(",") if ns.strip()]
        if not namespaces:
            all_ns = data_store.list_namespaces()
            file_ns = [ns for ns in all_ns if ns.startswith("files:")]
            if file_ns:
                namespaces = file_ns

        if not namespaces:
            return {"outputText": json.dumps({"error": f"No namespaces provided. Available: {data_store.list_namespaces()}"})}

        repo_name = "unknown"
        for ns in namespaces:
            if ns.startswith("files:"):
                repo_name = ns.replace("files:", "")
                break

        print(f"Discovering architecture for: {repo_name}", flush=True)
        print(f"Namespaces: {namespaces}", flush=True)

        # =============================================================
        # Model configuration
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

        AGENT_NAME = "asvs_discover"
        _resolved, _extras = _load_tiers(
            ("MEDIUM",),
            ("ASVS_DISCOVER_CLASSIFY_TIMEOUT",
             "ASVS_DISCOVER_DOMAIN_MAX_TOKENS",
             "ASVS_DISCOVER_DOMAIN_TIMEOUT",
             "ASVS_DISCOVER_FP_TIMEOUT",
             "ASVS_DISCOVER_MAX_FILES_PER_BATCH",
             "ASVS_DISCOVER_SCOPE_MAX_TOKENS",
             "ASVS_DISCOVER_SCOPE_TIMEOUT"),
        )
        tier = _make_tier(_resolved)

        CLASSIFY_TIMEOUT = int(_extras["ASVS_DISCOVER_CLASSIFY_TIMEOUT"])
        # Reasoning for the classification batches. Unset = the MEDIUM tier's.
        # With thinking on, gemma4-26b often spends its whole answer thinking
        # (release-app, 2026-12-10: 43,636 chars of reasoning and
        # no answer), and only the no-think retry below produces the result --
        # so the first call is wasted time. "none" goes straight to it.
        _cls_r = (os.environ.get("ASVS_DISCOVER_CLASSIFY_REASONING") or "").strip()
        CLASSIFY_TIER = tier("MEDIUM", reasoning_effort=_cls_r) if _cls_r else tier("MEDIUM")
        DOMAIN_MAX_TOKENS = int(_extras["ASVS_DISCOVER_DOMAIN_MAX_TOKENS"])
        DOMAIN_TIMEOUT = int(_extras["ASVS_DISCOVER_DOMAIN_TIMEOUT"])
        FP_TIMEOUT = int(_extras["ASVS_DISCOVER_FP_TIMEOUT"])
        MAX_FILES_PER_BATCH = int(_extras["ASVS_DISCOVER_MAX_FILES_PER_BATCH"])
        # Per-domain file scoping. Output is one domain's file list, so this is
        # much smaller than the old combined domain+files call.
        SCOPE_MAX_TOKENS = int(_extras["ASVS_DISCOVER_SCOPE_MAX_TOKENS"])
        SCOPE_TIMEOUT = int(_extras["ASVS_DISCOVER_SCOPE_TIMEOUT"])

        # Single tier: every call here is MEDIUM-shaped. The domain-generation
        # call raises max_tokens (the domain JSON echoes a lot of structure)
        # and takes a long timeout.
        MEDIUM = tier("MEDIUM")
        # Reasoning for the domain-generation call. Unset = the MEDIUM tier's.
        # On large repos gemma4-26b thinks through its whole budget and only
        # the no-think retry answers (a 17k-file gateway, 2026-12-15, twice), so
        # "none" skips the wasted first call.
        _dom_r = (os.environ.get("ASVS_DISCOVER_DOMAIN_REASONING") or "").strip()
        _domain = tier("MEDIUM", max_tokens=DOMAIN_MAX_TOKENS, timeout=DOMAIN_TIMEOUT,
                       **({"reasoning_effort": _dom_r} if _dom_r else {}))

        CONTEXT_WINDOW = get_context_window(MEDIUM["provider"], MEDIUM["model"])
        # Classification answers grow with the files in a batch, and the
        # file-count cap (ASVS_DISCOVER_MAX_FILES_PER_BATCH, 1200 live) does not
        # bind first: on vllm 2026-12-08 the token limit gave ~131 files per
        # batch. So the platform budget may only lower this limit, never
        # raise it, or each batch would carry ~230 files into the same 16k
        # answer and 300s timeout.
        _medium_budget = input_budget(MEDIUM)
        SAFE_LIMIT = int(CONTEXT_WINDOW * 0.40)
        if _medium_budget:
            SAFE_LIMIT = min(SAFE_LIMIT, int(_medium_budget * 0.60))

        # Hoisted: classification (Step 1) and the scoping pool (Step 3) both
        # need these, and Step 1 runs first.
        def _env_flag(name, default):
            return os.environ.get(name, default).strip().lower() not in ("0", "false", "no", "off", "")

        def _is_non_implementation(path):
            pl = path.lower()
            name = pl.rsplit("/", 1)[-1]
            if (re.search(r"(^|/)(tests?|testing|src/test)/", pl)
                    or name.startswith("test_")
                    or re.search(r"_test\.\w+$|test\.java$|\.spec\.\w+$", name)):
                return True                                      # tests
            if pl.endswith(".pyi") or "/typestubs/" in f"/{pl}":
                return True                                      # type stubs
            if (re.search(r"\.(md|rst|txt|adoc)$", pl)
                    or re.search(r"(^|/)docs?/", pl)):
                return True                                      # docs
            return False

        # =============================================================
        # Step 1: Read file paths and previews
        # =============================================================
        print("\n=== Step 1: Reading file paths and previews ===", flush=True)

        SKIP_DIRS = {
            'node_modules', 'vendor', 'third_party', 'third-party',
            'dist', 'build', 'out', 'target',
            '__pycache__', '.pytest_cache', '.mypy_cache', 'coverage', '.next', '.nuxt',
            'assets', 'images', 'img', 'static/images', 'static/fonts', 'static/webfonts',
            'public/images', 'fonts', 'webfonts',
            '.github/workflows',
            'venv', '.venv', 'env', '.env',
            '.git', '.idea', '.vscode',
        }
        SKIP_FILES = {
            'package-lock.json', 'yarn.lock', 'poetry.lock', 'Cargo.lock',
            'composer.lock', 'pnpm-lock.yaml', 'Gemfile.lock', 'uv.lock',
            'LICENSE', 'LICENSE.md', 'LICENSE.txt',
            'README.md', 'README.rst', 'README.txt', 'README',
            'CHANGELOG.md', 'CHANGELOG', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md',
            '.gitignore', '.dockerignore', '.prettierrc', '.eslintrc', '.editorconfig',
            '.npmrc', '.yarnrc',
        }
        SKIP_EXTENSIONS = {
            '.min.js', '.min.css', '.bundle.js', '.bundle.css',
            '.map', '.css', '.scss', '.less', '.sass', '.styl',
            '.woff', '.woff2', '.ttf', '.eot', '.otf',
            '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.bmp',
            '.mp3', '.mp4', '.wav', '.avi', '.mov', '.webm', '.ogg',
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
            '.zip', '.tar', '.gz', '.rar', '.7z', '.lock',
            '.exe', '.dll', '.so', '.dylib', '.pyc', '.pyo', '.class', '.o', '.obj',
        }

        def should_skip_file(filepath):
            path_lower = filepath.lower()
            parts = filepath.split('/')
            for part in parts[:-1]:
                if part.lower() in SKIP_DIRS:
                    return True
            filename = parts[-1] if parts else ''
            if filename in SKIP_FILES:
                return True
            for ext in SKIP_EXTENSIONS:
                if path_lower.endswith(ext):
                    return True
            return False

        all_files = {}
        for ns in namespaces:
            if not ns.startswith("files:"):
                # Supplemental namespaces (audit_guidance:*, threat-model docs,
                # vendored-lib code, etc.) are loaded by the audit/bundle phase
                # as additional context. Discover only classifies primary
                # source code, so skip non-primary namespaces here.
                print(f"  [discover] skipping non-primary namespace for classification: {ns}", flush=True)
                continue
            ns_store = data_store.use_namespace(ns)
            keys = ns_store.list_keys()
            file_contents = ns_store.get_many(keys) if keys else {}
            for k, v in file_contents.items():
                if v is not None and not should_skip_file(k):
                    content = v if isinstance(v, str) else json.dumps(v, default=str) if v else ""
                    all_files[k] = content

        print(f"Total code files: {len(all_files)}", flush=True)

        if not all_files:
            return {"outputText": json.dumps({"error": f"No code files found in namespaces {namespaces}"})}

        # WHAT CLASSIFICATION READS. On the two concurrent L1 scans of
        # 2026-09-30, discovery was 31-39% of each run and sent ~7.6M prompt
        # tokens -- more than the audit -- because it previews every code file
        # in repos of ~9,700 files. Two things were being paid for and thrown
        # away:
        #
        #   - tests, docs and type stubs are previewed, classified, and then
        #     excluded from the candidate pool anyway (they have been since
        #     the pool was widened to all five classification lists). They stay
        #     in all_files, so documentation requirements can still pull docs
        #     into scope; they are simply not worth a classification call.
        #   - 30 preview lines per file is more than the classifier needs for
        #     most files, and it is paid ~9,700 times.
        #
        # ASVS_DISCOVER_PREVIEW_LINES (default 30, unchanged) sets the preview
        # length; ASVS_DISCOVER_CLASSIFY_ALL=true restores classifying every
        # file if a repo's layout makes the exclusions wrong.
        _preview_lines = max(5, int(os.environ.get("ASVS_DISCOVER_PREVIEW_LINES", "30")))
        _classify_all = _env_flag("ASVS_DISCOVER_CLASSIFY_ALL", "false")
        classify_files = (dict(all_files) if _classify_all else
                          {k: v for k, v in all_files.items() if not _is_non_implementation(k)})
        if not classify_files:                      # a repo of nothing but tests
            classify_files = dict(all_files)
        _skipped = len(all_files) - len(classify_files)
        if _skipped or _preview_lines != 30:
            print(f"  Classifying {len(classify_files)} of {len(all_files)} file(s)"
                  + (f"; skipped {_skipped} test/doc/stub" if _skipped else "")
                  + f"; {_preview_lines}-line previews", flush=True)

        file_previews = {}
        for path, content in classify_files.items():
            lines = content.split('\n')
            file_previews[path] = '\n'.join(lines[:_preview_lines])

        total_lines = sum(len(content.split('\n')) for content in all_files.values())
        print(f"Total lines: {total_lines}", flush=True)

        # =============================================================
        # Step 2: Architecture classification (Sonnet, batched)
        # =============================================================
        # Previously: single Sonnet call with as many file previews as
        # would fit, OR path-only mode when even the path list barely
        # fit. For big repos (airflow-core ~2,332 files), the previews
        # mode silently truncated to the first N files that fit, and
        # the path-only mode forced Sonnet to classify the architecture
        # from filenames alone. Both produced poor architecture data,
        # which downstream caused Step 3 to hallucinate file paths
        # because it had nothing accurate to anchor against.
        #
        # Now: chunk files into preview-sized batches, classify each
        # in parallel, then merge the partial architectures. Every
        # file gets a preview-level look. Same downstream contract —
        # `architecture` ends up as a single merged dict.
        print("\n=== Step 2: Architecture classification (batched) ===", flush=True)

        CLASSIFY_PROMPT = """You are a security architect analyzing a codebase structure.

Given the file paths and code previews below, identify the codebase's security architecture.

Return ONLY a JSON object with this structure:
{
  "framework": "e.g., FastAPI, Django, Flask, Express, Spring",
  "language": "e.g., Python, Java, JavaScript",
  "auth_systems": [
    {"name": "description", "files": ["path1", "path2"]}
  ],
  "api_layers": [
    {"name": "description", "files": ["path1", "path2"]}
  ],
  "data_layer": {
    "database": "e.g., SQLAlchemy, Django ORM",
    "encryption": "e.g., Fernet, bcrypt",
    "secrets": "e.g., Vault, env vars, config file",
    "files": ["path1", "path2"]
  },
  "execution_model": {
    "description": "e.g., async web server, task workers, DAG executor",
    "files": ["path1", "path2"]
  },
  "security_relevant_areas": [
    {"area": "short name", "description": "what it does", "files": ["path1", "path2"]}
  ],
  "trust_model": "one paragraph describing who is trusted and what boundaries exist"
}

Use EXACT file paths from the FILES section. Do not abbreviate, normalize, or
invent paths — downstream tooling uses these as cache and audit keys.
"""

        template_tokens = est_tokens(CLASSIFY_PROMPT, MEDIUM["provider"], MEDIUM["model"])
        preview_budget = SAFE_LIMIT - template_tokens

        # Build batches of files-with-previews that each fit within budget.
        # Order by path for stable batching across re-runs.
        #
        # Bounded by BOTH an input-token budget AND a file count. Classifying
        # a large input in one call can need more than the output cap to emit,
        # truncating the JSON mid-structure; capping files-per-batch keeps the
        # emitted classification comfortably under the output ceiling.
        # ASVS_DISCOVER_MAX_FILES_PER_BATCH is env-driven (fail-loud), read above.
        _max_files_per_batch = MAX_FILES_PER_BATCH
        arch_batches = []
        current_entries = []
        current_tokens = 0
        for path in sorted(classify_files.keys()):
            entry = f"\n--- {path} ---\n{file_previews[path]}\n"
            entry_tokens = est_tokens(entry, MEDIUM["provider"], MEDIUM["model"])
            over_tokens = current_tokens + entry_tokens > preview_budget
            over_files = len(current_entries) >= _max_files_per_batch
            if (over_tokens or over_files) and current_entries:
                arch_batches.append(current_entries)
                current_entries = []
                current_tokens = 0
            current_entries.append(entry)
            current_tokens += entry_tokens
        if current_entries:
            arch_batches.append(current_entries)

        print(f"  Batches: {len(arch_batches)} ({sum(len(b) for b in arch_batches)} files with previews)", flush=True)

        async def classify_batch(i, entries):
            # CLASSIFY_PROMPT is identical for every batch; only the files vary.
            # It goes as cache_prefix (a cache_control block on Claude, prepended
            # text elsewhere) and the message carries only the variable part.
            # llm_service joins the two with "\n\n", which is exactly the
            # separator this prompt always had, so the bytes a non-caching model
            # receives are unchanged.
            content = f"FILES (batch {i+1}/{len(arch_batches)}):\n" + "".join(entries)

            def _parse_classification(result):
                """Parse a classification result with the full recovery ladder:
                greedy extract -> sanitize (fixes 'Expecting value' malformations)
                -> repair (fixes truncation). Returns dict or None."""
                if not result:
                    return None
                json_match = re.search(r'\{[\s\S]*\}', result)
                if not json_match:
                    return None
                raw = json_match.group()
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    pass
                # (a) sanitize common malformations (trailing commas, Python
                # literals, comments) -> fixes the 'Expecting value' class that
                # repair can't touch.
                try:
                    sanitized = _sanitize_json_text(raw)
                    parsed = json.loads(sanitized)
                    print(f"  Batch {i+1}: recovered via sanitize", flush=True)
                    return parsed
                except json.JSONDecodeError:
                    pass
                # (b) truncation repair (close unterminated structures).
                try:
                    repaired = _repair_truncated_json(raw)
                    if repaired is not None:
                        parsed = json.loads(_sanitize_json_text(repaired))
                        print(f"  Batch {i+1}: recovered via repair", flush=True)
                        return parsed
                except json.JSONDecodeError:
                    pass
                return None

            try:
                result, _ = await call_llm(
                    provider=CLASSIFY_TIER["provider"], model=CLASSIFY_TIER["model"],
                    messages=[{"role": "user", "content": content}],
                    parameters=CLASSIFY_TIER["params"],
                    timeout=CLASSIFY_TIMEOUT,
                    cache_prefix=CLASSIFY_PROMPT, **_stream_kw(CLASSIFY_TIER))
                partial = _parse_classification(result)
                # (c) If still unparseable AND thinking is on, retry once with
                # thinking disabled. Thinking-on destabilizes Gemma's JSON
                # (observed: 'Expecting value' mid-object). A no-think retry
                # usually yields clean strict JSON. Only fires on parse failure.
                if partial is None and CLASSIFY_TIER["params"].get("reasoning_effort"):
                    print(f"  Batch {i+1}: unparseable with thinking on; "
                          f"retrying once with thinking disabled", flush=True)
                    _classify_nothink = tier("MEDIUM", reasoning_effort="none")
                    result2, _ = await call_llm(
                        provider=_classify_nothink["provider"],
                        model=_classify_nothink["model"],
                        messages=[{"role": "user", "content": content}],
                        parameters=_classify_nothink["params"],
                        timeout=CLASSIFY_TIMEOUT,
                        cache_prefix=CLASSIFY_PROMPT, **_stream_kw(_classify_nothink))
                    partial = _parse_classification(result2)
                if partial is not None:
                    print(f"  Batch {i+1}: {len(partial.get('auth_systems', []))} auth, "
                          f"{len(partial.get('api_layers', []))} api, "
                          f"{len(partial.get('security_relevant_areas', []))} areas",
                          flush=True)
                    return partial
                print(f"  Batch {i+1} FAILED: unparseable JSON after "
                      f"sanitize, repair, and no-think retry", flush=True)
            except Exception as e:
                print(f"  Batch {i+1} FAILED: {e}", flush=True)
            return None

        # Bound classification concurrency by the MEDIUM tier's concurrency
        # (env-driven). Unbounded gather fired every batch at once against a
        # single endpoint, which stalls at low quota. At concurrency=1 this is
        # effectively serial; raise the tier concurrency in env to widen it.
        _classify_sem = asyncio.Semaphore(max(1, MEDIUM.get("concurrency", 1)))

        async def _classify_bounded(i, b):
            async with _classify_sem:
                return await classify_batch(i, b)

        partial_architectures = await asyncio.gather(*[
            _classify_bounded(i, b) for i, b in enumerate(arch_batches)
        ])
        partial_architectures = [p for p in partial_architectures if p]

        if not partial_architectures:
            return {"outputText": json.dumps({"error": "Failed to classify codebase architecture (all batches failed)"})}

        # Deterministic merge: dedupe arrays by name/area, union files lists,
        # first-wins for scalars, take the most-complete dict for nested objects.
        # Programmatic merge is preferred over an LLM synthesis call because it
        # is reproducible, free, and can't introduce its own hallucinations.
        def _merge_architectures(parts):
            if len(parts) == 1:
                return parts[0]
            merged = {
                "framework": "",
                "language": "",
                "auth_systems": [],
                "api_layers": [],
                "data_layer": {},
                "execution_model": {},
                "security_relevant_areas": [],
                "trust_model": "",
            }
            # Scalar fields: first non-empty wins
            for p in parts:
                for k in ("framework", "language", "trust_model"):
                    if not merged[k] and p.get(k):
                        merged[k] = p[k]
            # Array-of-dict fields: dedupe by identifying key, union files
            for arr_key, id_key in (
                ("auth_systems", "name"),
                ("api_layers", "name"),
                ("security_relevant_areas", "area"),
            ):
                by_id = {}
                for p in parts:
                    for item in p.get(arr_key, []) or []:
                        if not isinstance(item, dict):
                            continue
                        ident = item.get(id_key, "") or ""
                        if ident not in by_id:
                            by_id[ident] = dict(item)
                        else:
                            existing_files = set(by_id[ident].get("files", []) or [])
                            existing_files.update(item.get("files", []) or [])
                            by_id[ident]["files"] = sorted(existing_files)
                merged[arr_key] = list(by_id.values())
            # Dict fields: pick the most complete (most keys with non-empty values)
            for k in ("data_layer", "execution_model"):
                best = {}
                best_score = -1
                for p in parts:
                    candidate = p.get(k) or {}
                    if not isinstance(candidate, dict):
                        continue
                    score = sum(1 for v in candidate.values() if v)
                    if score > best_score:
                        best = candidate
                        best_score = score
                # The most complete batch supplies the descriptive fields, but
                # its `files` must be the union across ALL batches. Keeping only
                # the winner's list silently discarded every other batch's data
                # layer and execution-model files -- each batch sees a different
                # slice of the repo, so the winner's list covered one slice.
                best = dict(best)
                union_files = []
                for p in parts:
                    candidate = p.get(k) or {}
                    if isinstance(candidate, dict):
                        union_files.extend(candidate.get("files", []) or [])
                if union_files:
                    best["files"] = sorted(set(union_files))
                merged[k] = best
            return merged

        architecture = _merge_architectures(partial_architectures)
        print(f"  Merged from {len(partial_architectures)} batch(es):", flush=True)
        print(f"    Framework: {architecture.get('framework', '?')}", flush=True)
        print(f"    Auth systems: {len(architecture.get('auth_systems', []))}", flush=True)
        print(f"    API layers: {len(architecture.get('api_layers', []))}", flush=True)
        print(f"    Security-relevant areas: {len(architecture.get('security_relevant_areas', []))}", flush=True)

        if not architecture:
            return {"outputText": json.dumps({"error": "Failed to classify codebase architecture"})}

        # =============================================================
        # Steps 3 & 4: domains and false-positive guidance run in PARALLEL
        # (both depend only on `architecture`)
        # =============================================================
        print("\n=== Steps 3 & 4: Domains + false-positive guidance (parallel) ===", flush=True)

        # ----- Step 3 prep -----
        asvs_sections_available = []
        sections_dropped_above_level = 0
        # Full requirement text per section, for the scoping prompts. Domain
        # generation gets a 100-character summary; scoping needs the whole
        # requirement to judge which files it concerns.
        _req_text = {}
        try:
            # Single get_all() load instead of list_keys + per-key
            # get(). With ~345 ASVS requirements, the old shape made
            # ~346 sequential CouchDB calls; get_all() is one round
            # trip regardless of N.
            asvs_ns = data_store.use_namespace("asvs")
            all_data = asvs_ns.get_all() or {}
            req_items = {k: v for k, v in all_data.items() if k.startswith("asvs:requirements:")}
            for rk in sorted(req_items.keys()):
                req = req_items[rk]
                if req:
                    section_id = rk.replace("asvs:requirements:", "")
                    # ASVS req levels are integers (1, 2, 3). Skip
                    # anything above the requested max; sections with
                    # missing/non-int levels default to 1 so they're
                    # always included rather than silently dropped.
                    try:
                        req_level_num = int(req.get("level", 1))
                    except (TypeError, ValueError):
                        req_level_num = 1
                    if req_level_num > max_level_num:
                        sections_dropped_above_level += 1
                        continue
                    req_level = req.get("level", "?")
                    _req_text[section_id] = (req.get("req_description", "") or "").strip()
                    desc = req.get("req_description", "")[:100]
                    asvs_sections_available.append(f"{section_id} (L{req_level}): {desc}")
            if level:
                print(
                    f"  Filtered ASVS sections to level {level}: "
                    f"{len(asvs_sections_available)} included, "
                    f"{sections_dropped_above_level} dropped above L{max_level_num}",
                    flush=True,
                )
        except Exception as e:
            print(f"  WARNING: Could not load ASVS sections: {e}", flush=True)

        # Show the model EVERY section, not just the first 200. ASVS v5 has
        # ~345 sections; truncating caused the model to hallucinate plausible-
        # looking IDs (e.g., "2.4.5") to fill out the "every section must appear
        # in exactly one domain" constraint, which downstream caused audits to
        # run against nonexistent requirements.
        asvs_list = "\n".join(asvs_sections_available)
        valid_section_ids = {
            line.split(" ", 1)[0] for line in asvs_sections_available
        }

        # The domain and false-positive prompts describe the architecture to the
        # model so it can group ASVS sections into domains and reason about
        # likely false positives. Neither task uses the per-area FILE LISTS --
        # domains are formed from area names/descriptions, and files are
        # attached later by the scoping pass. But the full architecture object
        # still carries every area's files array, which dominates its size: on
        # camel the file lists were ~63% of the serialized architecture and
        # pushed the domain prompt to ~49.5k input tokens, one over Gemma's
        # 65,536 ceiling once the 16k output reservation was added. Strip files
        # for these two prompts. This does not affect scoping, which reads the
        # untouched `architecture` object.
        def _strip_area_files(arch):
            import copy as _copy
            slim = _copy.deepcopy(arch)
            for _key in ("security_relevant_areas", "auth_systems", "api_layers"):
                for _item in slim.get(_key, []) or []:
                    if isinstance(_item, dict):
                        _item.pop("files", None)
            return slim

        def _slim_arch_for_domains(arch):
            """Slim the architecture for the domain prompt, harder on big repos.

            _strip_area_files only drops per-item `files` lists; it does NOT
            reduce the NUMBER of items. On a large repo (e.g. superset: 147
            security areas + 59 auth systems + 46 api layers = 252 items) the
            domain prompt is enormous even after files are stripped, and the
            MEDIUM model (Gemma, with thinking on) either overflows its input
            window or spends its whole output budget inside the thinking block
            and returns ZERO content tokens -> "Domains FAILED: no JSON object
            found (0 chars)".

            Fix: for each item keep ONLY its name/area + a length-capped
            description; drop every other field. That preserves what the model
            needs to group sections into architecture-aware domains (the item
            names and a hint of purpose) while cutting the prompt dramatically
            on repos with hundreds of items. Small repos are unaffected -- the
            fields kept are the ones they already had.
            """
            slim = _strip_area_files(arch)
            _DESC_CAP = 200

            def _name_key(item, keys):
                for k in keys:
                    if isinstance(item, dict) and item.get(k):
                        return k
                return None

            for _key, _name_fields in (
                ("security_relevant_areas", ("area", "name")),
                ("auth_systems", ("name", "area")),
                ("api_layers", ("name", "area")),
            ):
                items = slim.get(_key, []) or []
                new_items = []
                for _item in items:
                    if not isinstance(_item, dict):
                        new_items.append(_item)
                        continue
                    nk = _name_key(_item, _name_fields)
                    keep = {}
                    if nk:
                        keep[nk] = _item[nk]
                    desc = _item.get("description")
                    if isinstance(desc, str) and desc:
                        keep["description"] = desc[:_DESC_CAP]
                    new_items.append(keep or _item)
                slim[_key] = new_items
            return slim

        _arch_slim = _slim_arch_for_domains(architecture)
        _arch_slim_json = json.dumps(_arch_slim, indent=2, default=str)
        _n_areas = len(_arch_slim.get("security_relevant_areas", []) or [])
        _n_auth = len(_arch_slim.get("auth_systems", []) or [])
        _n_api = len(_arch_slim.get("api_layers", []) or [])
        print(f"  [discover] domain prompt architecture: {_n_areas} areas, "
              f"{_n_auth} auth, {_n_api} api; slimmed arch JSON "
              f"{len(_arch_slim_json):,} chars", flush=True)

        _posture_block = ""
        if security_posture_text:
            _posture_block = (
                "\n## Project Security Posture (context, not blinders)\n"
                "The project documents the posture below. Use it to FOCUS domains "
                "on what matters for this project's stated model. Do NOT drop "
                "coverage of any section because the posture implies it is "
                "delegated or out of scope -- coverage stays complete; the posture "
                "only helps you prioritize and frame.\n\n"
                f"{security_posture_text}\n"
            )

        DOMAIN_PROMPT = f"""Based on this codebase architecture, generate security audit domains.

## Codebase Architecture
{_arch_slim_json}

## Available ASVS Sections
{asvs_list}
{_posture_block}
## Instructions

Generate security domains that reflect THIS codebase's actual architecture.
Each domain should:
1. Have a short snake_case name
2. Map to specific ASVS sections from the list above
3. Include a context paragraph that an auditor needs to understand this domain

Group ASVS sections by the code area they'd be testing, NOT by ASVS chapter number.

CRITICAL: **Every single ASVS section listed above MUST appear in exactly one domain.**
Do NOT skip sections. If a section doesn't fit neatly into an architecture-specific
domain, assign it to a "general_security" domain. Count your sections — the total
across all domains must equal the number of sections listed above.

Do NOT list files. File scoping is derived separately from the architecture
data; your job is only to group ASVS sections into architecture-aware domains
with context. (Echoing file paths made the output scale with repo size and
overflow on large repos.)

Return ONLY a JSON object:
{{
  "domains": [
    {{
      "name": "snake_case_name",
      "description": "what this domain covers",
      "asvs_sections": ["X.Y.Z", ...],  // BARE IDs ONLY, e.g. "6.2.1" — never "6.2.1 (L1)" or "6.2.1: ...". Copy only the ID, not the level or description shown in the section list.
      "context": "paragraph explaining the architecture of this domain for auditors"
    }}
  ],
  "total_sections_assigned": 999
}}"""

        FP_PROMPT = f"""Based on this codebase architecture, identify patterns that an ASVS security auditor would INCORRECTLY flag as vulnerabilities.

## Codebase Architecture
{json.dumps(_arch_slim, indent=2, default=str)}

For each false positive pattern, write a concise statement:
"[What auditor would flag] is intentional because [reason] — auditors should focus on [what matters instead]"

Return ONLY a JSON array of strings:
[
  "Pattern X is intentional because Y — auditors should focus on Z instead",
  ...
]"""

        async def call_for_domains():
            # Retries handled centrally in call_llm. On exhaustion the
            # discover step returns an error envelope and the orchestrator
            # aborts the audit — preferable to silently proceeding with
            # bogus domain assignments.
            # (A) max_tokens raised from 32000 to 64000. The domain JSON echoes
            # every file path into per-domain "files" arrays, so output size
            # scales with repo file count, not domain count. On very large
            # repos (e.g. hadoop) 32000 truncated the JSON mid-structure and
            # json.loads failed with a cryptic "Expecting ',' delimiter". 64000
            # is near Sonnet's practical output ceiling — it covers the large
            # repos but is NOT unbounded; a big enough repo can still overflow,
            # which is what (B) below handles gracefully.
            try:
                result, _ = await call_llm(
                    provider=_domain["provider"], model=_domain["model"],
                    messages=[{"role": "user", "content": DOMAIN_PROMPT}],
                    parameters=_domain["params"],
                    timeout=_domain["timeout"], **_stream_kw(_domain))
            except Exception as e:
                print(f"  Domains FAILED (LLM call): {type(e).__name__}: {e}",
                      flush=True)
                return None

            # Empty-output guard. On a large repo with thinking ON, the MEDIUM
            # model can consume its entire output budget inside the reasoning
            # block and return ZERO content tokens (observed on a large L3 run:
            # 252 arch items + 345 sections + reasoning_effort=medium ->
            # "no JSON object found (0 chars)"). A smaller max_tokens retry
            # would make it WORSE. Instead retry ONCE with thinking disabled so
            # the whole budget goes to the answer. Only fires when the first
            # result is empty/whitespace, so it costs nothing on the normal path.
            if ((not result or not result.strip())
                    and "reasoning_effort" in (_domain["params"] or {})):
                print("  [discover] domain call returned empty output "
                      "(likely thinking consumed the full budget on a large "
                      "prompt); retrying once with thinking disabled",
                      flush=True)
                _domain_nothink = tier("MEDIUM", max_tokens=DOMAIN_MAX_TOKENS,
                                       timeout=DOMAIN_TIMEOUT,
                                       reasoning_effort="none")
                try:
                    result, _ = await call_llm(
                        provider=_domain_nothink["provider"],
                        model=_domain_nothink["model"],
                        messages=[{"role": "user", "content": DOMAIN_PROMPT}],
                        parameters=_domain_nothink["params"],
                        timeout=_domain_nothink["timeout"], **_stream_kw(_domain_nothink))
                except Exception as e:
                    print(f"  Domains FAILED (no-think retry): "
                          f"{type(e).__name__}: {e}", flush=True)
                    return None
                if not result or not result.strip():
                    print("  Domains FAILED: empty output even with thinking "
                          "disabled — the domain prompt is likely too large for "
                          "the MEDIUM model's input window. Consider a smaller "
                          "repo scope or batched domain generation.", flush=True)
                    return None

            # (B) Truncation-tolerant parse. call_llm returns only (content,
            # thoughts) — no finish_reason — so truncation can't be detected
            # from API metadata; it's detected structurally here. Three tiers:
            #   1. parse the matched {...} as-is (the normal path);
            #   2. if that fails, attempt to REPAIR likely-truncated JSON by
            #      closing unterminated strings/arrays/objects, then re-parse;
            #   3. if repair also fails, emit a PRECISE diagnostic (output size
            #      + offset) so the failure reads as "truncated/too large",
            #      not a cryptic delimiter error.
            # Prefer the first COMPLETE balanced object -- this tolerates the
            # model emitting valid JSON followed by trailing prose or a second
            # code block (which greedy regex would swallow, causing a spurious
            # "Extra data" that looks like truncation but is not).
            raw = _first_json_object(result)
            if raw is None:
                # No balanced object closed. Fall back to the greedy span so
                # the repair path can attempt genuinely-truncated output.
                json_match = re.search(r'\{[\s\S]*\}', result)
                if not json_match:
                    print(f"  Domains FAILED: no JSON object found in domain "
                          f"output ({len(result)} chars)", flush=True)
                    return None
                raw = json_match.group()
            try:
                return json.loads(raw)
            except json.JSONDecodeError as e:
                repaired = _repair_truncated_json(raw)
                if repaired is not None:
                    try:
                        parsed = json.loads(repaired)
                        print(f"  WARNING: domain JSON was truncated/malformed "
                              f"at ~char {e.pos} of {len(raw)}; recovered "
                              f"{len(parsed.get('domains', []))} domain(s) via "
                              f"repair. Some sections/files may be missing — "
                              f"the orchestrator's chapter-pass fallback will "
                              f"cover any unassigned sections.", flush=True)
                        return parsed
                    except json.JSONDecodeError:
                        pass
                # Unrecoverable. Distinguish the two real causes.
                near = raw[max(0, e.pos - 60):e.pos + 60]
                _closed = raw.rstrip().endswith("}")
                _cause = ("The object never closed -- likely TRUNCATION at the "
                          "output token cap."
                          if not _closed else
                          "A complete object was followed by extra text the "
                          "model added (not truncation); check the domain "
                          "prompt for chatter or an unfilled template value.")
                print(f"  Domains FAILED: domain JSON unparseable at char "
                      f"{e.pos}/{len(raw)} ({e.msg}). {_cause} "
                      f"Context near the break: ...{near}...", flush=True)
                return None

        async def call_for_fp_guidance():
            try:
                result, _ = await call_llm(
                    provider=MEDIUM["provider"], model=MEDIUM["model"],
                    messages=[{"role": "user", "content": FP_PROMPT}],
                    parameters=MEDIUM["params"],
                    timeout=FP_TIMEOUT, **_stream_kw(MEDIUM))
                json_match = re.search(r'\[[\s\S]*\]', result)
                if json_match:
                    return json.loads(json_match.group())
            except Exception as e:
                print(f"  FP guidance failed ({type(e).__name__}), continuing without", flush=True)
            return []

        # Sequential, not gather. Reverted from parallel: at low quota the two
        # calls (one large domain call, one fp-guidance) issued simultaneously
        # against a single endpoint both stall to their timeout ceiling -- the
        # shape seen repeatedly on cxf/camel. The 1-2 min the parallelism saved
        # is not worth a 10-30 min paired stall. Restore the gather once quota
        # allows, gated behind a shared semaphore.
        domain_result = await call_for_domains()
        false_positive_guidance = await call_for_fp_guidance()

        if not domain_result:
            return {"outputText": json.dumps({"error": "Failed to generate security domains"})}

        domains = domain_result.get("domains", [])
        assigned_count = sum(len(d.get("asvs_sections", [])) for d in domains)
        print(f"  Generated {len(domains)} domains, {assigned_count}/{len(asvs_sections_available)} sections assigned", flush=True)

        # Validate discovery output against the authoritative ASVS set.
        # The model occasionally hallucinates section IDs (e.g., "2.4.5" when
        # v5 has no such requirement). Drop any unrecognized IDs so they don't
        # leak into the audit phase as wasted Opus calls.
        if valid_section_ids:
            total_dropped = 0

            # Normalize a model-emitted section ID to its bare form before
            # validating. The section list shown in the prompt formats each
            # entry as "6.2.1 (L1): description"; stronger models copy just the
            # bare "6.2.1" into their output, but weaker ones (observed on Gemma
            # 2026-07-27) echo the display decoration -- "6.2.1 (L1)" -- which
            # then fails an exact-match against valid_section_ids (bare IDs) and
            # gets dropped as "hallucinated". On that run ALL 73 assigned
            # sections were dropped this way, leaving 0 sections and aborting the
            # whole audit with "No ASVS sections match level L1". Strip a
            # trailing " (Ln)" / whitespace and re-check, so a real ID decorated
            # with its level is recovered rather than discarded. A genuinely
            # invalid ID still fails and is still dropped.
            def _bare_section_id(s):
                if not isinstance(s, str):
                    return s
                # cut at the first space or paren: "6.2.1 (L1)" -> "6.2.1",
                # "6.2.1: desc" -> "6.2.1", "6.2.1" -> "6.2.1"
                return re.split(r"[\s(:]", s.strip(), 1)[0]

            for d in domains:
                requested = d.get("asvs_sections", [])
                valid = []
                dropped = []
                for s in requested:
                    bare = _bare_section_id(s)
                    if bare in valid_section_ids:
                        valid.append(bare)
                    else:
                        dropped.append(s)
                if dropped:
                    total_dropped += len(dropped)
                    print(f"    {d['name']}: dropping {len(dropped)} hallucinated section(s): {dropped[:5]}{'...' if len(dropped) > 5 else ''}", flush=True)
                d["asvs_sections"] = valid
            if total_dropped:
                print(f"  Dropped {total_dropped} hallucinated section IDs from discovery output", flush=True)

        # ---------------------------------------------------------------
        # One section, one domain. Domains are generated independently, so
        # the same requirement lands in several of them: run 2026-09-29
        # assigned 391 slots to 345 requirements and audited 47 sections
        # twice, in different domains and against different file sets. Each
        # duplicate is a full extra work item -- its domain's whole file set
        # re-read -- and it produces duplicate findings that cross-domain
        # deduplication then has to merge (8 merges that run).
        #
        # A duplicated section is kept in the domain with the fewest sections
        # and dropped from the rest: the smaller domain is the more
        # specialised one, and the catch-all (99 sections that run) is where
        # a requirement gets the least attention. Ties break on domain name so
        # the outcome is reproducible.
        if domains:
            _owner = {}
            for _d in sorted(domains, key=lambda x: (len(x.get("asvs_sections", []) or []),
                                                     x.get("name", ""))):
                for _sec in _d.get("asvs_sections", []) or []:
                    _owner.setdefault(_sec, _d.get("name", ""))
            _dupes = 0
            for _d in domains:
                _keep = [x for x in (_d.get("asvs_sections", []) or [])
                         if _owner.get(x) == _d.get("name", "")]
                _lost = len(_d.get("asvs_sections", []) or []) - len(_keep)
                if _lost:
                    _dupes += _lost
                    print(f"    {_d.get('name', '?')}: {_lost} section(s) also claimed by a "
                          f"more specialised domain; dropped here", flush=True)
                _d["asvs_sections"] = _keep
            if _dupes:
                # A domain that claimed only sections owned elsewhere is left
                # empty; drop it rather than carry a pass with nothing to audit.
                _empty = [d.get("name", "?") for d in domains if not d.get("asvs_sections")]
                if _empty:
                    domains = [d for d in domains if d.get("asvs_sections")]
                    print(f"    dropped {len(_empty)} domain(s) left with no sections: "
                          f"{', '.join(_empty[:5])}{'...' if len(_empty) > 5 else ''}", flush=True)
                _total = sum(len(d.get("asvs_sections", []) or []) for d in domains)
                print(f"  Deduplicated {_dupes} duplicate section assignment(s); "
                      f"{_total} section(s) across {len(domains)} domain(s)", flush=True)

        # ---------------------------------------------------------------
        # Per-domain file scoping (model-side matching, batched).
        #
        # HISTORY: originally the single domain call returned a "files" array
        # per domain. That matched well but its OUTPUT scaled with
        # repo_file_count x domain_count -- on camel roughly 118k tokens worst
        # case -- so it truncated/stalled on large repos (cxf, camel). The
        # first fix removed file scoping from the model and gave every domain
        # the SAME union of all security-relevant-area files. That killed the
        # overflow but caused a worse regression: every domain got an identical
        # ~300-file list, so (a) Opus re-read the whole architecture for every
        # bundle, and (b) bundle/audit skip relevance filtering whenever
        # includeFiles is non-empty, so per-bundle relevance scoring silently
        # stopped running altogether.
        #
        # FIX: keep model-side matching (it worked) but BATCH it -- one call
        # per domain instead of one call for all domains. Output is then
        # bounded by a single domain's file list (~7.5k tokens worst case on
        # camel) instead of the cross product, which fits comfortably. Input is
        # the architecture plus one domain's text (~11k tokens), which also
        # fits inside Gemma's 40% input cap if MEDIUM moves self-hosted.
        #
        # Returned paths are validated against all_files, exactly as the
        # original did, so hallucinated paths cannot reach bundle as broken
        # includeFiles patterns.
        # ---------------------------------------------------------------
        # CANDIDATE POOL. Built from ALL FIVE of classification's file lists:
        # security_relevant_areas, auth_systems, api_layers, data_layer and
        # execution_model. It used to read security_relevant_areas alone, so
        # files classification had correctly placed under auth systems or API
        # layers never reached scoping. On run 332fb14 that dropped 50
        # implementation files -- app/sessions.py, app/ldap.py,
        # app/principal.py and 23 of 24 app/post/* handlers among them -- and
        # the authorization domain was scoped to one implementation file plus
        # docs, tests and type stubs. Its audit found nothing because it was
        # shown no access-control code.
        #
        # Tests, type stubs and docs are excluded: they took the slots the code
        # needs, and the auditor was scoring controls "documented" from them.
        # Project docs still reach the audit through the security profile and
        # the audit_guidance namespace, which every bundle loads regardless.
        # Measured on 332fb14 (three repeats, same domains): implementation
        # share of scoped files 54% -> 98%, mean files per domain 17.1 -> 18.7.
        #
        # If exclusion would leave nothing (a docs-only repo), the unfiltered
        # pool is used rather than scoping against an empty list.

        def _arch_files(key):
            value = architecture.get(key)
            out = []
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        out.extend(item.get("files", []) or [])
            elif isinstance(value, dict):
                out.extend(value.get("files", []) or [])
            return out

        _pool_lists = ("security_relevant_areas", "auth_systems", "api_layers",
                       "data_layer", "execution_model")
        _classified = []
        for _key in _pool_lists:
            _classified.extend(f for f in _arch_files(_key) if f in all_files)
        _classified = list(dict.fromkeys(_classified))              # dedupe, keep order
        _candidate_files = [f for f in _classified if not _is_non_implementation(f)]
        _excluded = len(_classified) - len(_candidate_files)
        if not _candidate_files and _classified:
            print(f"  [discover] every classified file is a test/doc/stub; "
                  f"scoping against the unfiltered {len(_classified)}", flush=True)
            _candidate_files = list(_classified)
        _per_list = ", ".join(
            f"{k.split('_')[0]} {len([f for f in _arch_files(k) if f in all_files])}"
            for k in _pool_lists)
        print(f"  Candidate pool: {len(_candidate_files)} file(s) from 5 lists "
              f"({_per_list}); excluded {_excluded} test/doc/stub", flush=True)

        # Scoping picks a subset of these, so a domain can never be scoped to a
        # file that classification never identified.
        # Reasoning for scoping and import expansion. Unset = the MEDIUM
        # tier's. Both prompts list hundreds of paths; with thinking on,
        # gemma4-26b spent its whole answer thinking on every large domain
        # (a 17k-file gateway, 2026-12-15: 8 of 9 expansion calls and 4 of 9
        # scoping calls came back empty). "none" skips the wasted first call.
        _scope_r = (os.environ.get("ASVS_DISCOVER_SCOPE_REASONING") or "").strip()
        _scope_kw = {"reasoning_effort": _scope_r} if _scope_r else {}
        _scope = tier("MEDIUM", max_tokens=SCOPE_MAX_TOKENS, timeout=SCOPE_TIMEOUT,
                      **_scope_kw)
        # Large candidate pools are scoped in chunks. The answer is a list of
        # paths, so a pool of 1,336 files can need more than the output
        # limit even with thinking off (litellm: answers cut off at 39-50k
        # chars), and a cut-off answer used to send the domain to every
        # candidate file -- four domains of 1,381 files each, which made the
        # audit read the whole gateway four times over.
        SCOPE_CHUNK_FILES = max(50, int(os.environ.get("ASVS_DISCOVER_SCOPE_CHUNK_FILES", "400")))
        _n_chunks = max(1, -(-len(_candidate_files) // SCOPE_CHUNK_FILES))
        _chunk_size = -(-len(_candidate_files) // _n_chunks) if _candidate_files else 0
        _scope_chunks = [_candidate_files[i:i + _chunk_size]
                         for i in range(0, len(_candidate_files), _chunk_size or 1)]
        _scope_sem = asyncio.Semaphore(max(1, MEDIUM.get("concurrency", 1)))

        def _requirements_block(sections, cap=700):
            """What a domain's requirements actually say. Scoping used to see
            only IDs ("8.1.1, 8.2.2, ..."), so the model had to recall ASVS 5.0
            by number -- which a self-hosted model cannot do reliably -- to know
            that 8.2.2 means object-level access checks and so the read handlers
            and storage writers matter."""
            lines = []
            for sid in sections or []:
                text = _req_text.get(sid, "")
                if text:
                    lines.append(f"- {sid}: {text[:cap]}")
            return "\n".join(lines)

        def _pick_paths(requested, numbered, accept=()):
            """Paths for a model's picks: a number n is numbered[n - 1], a
            string is kept when it is in `numbered` or `accept`. Anything else
            is dropped."""
            out, on_list = [], set(numbered)
            for x in requested or []:
                if isinstance(x, bool):
                    continue
                if isinstance(x, str) and x.strip().isdigit():
                    x = int(x.strip())
                if isinstance(x, int):
                    if 1 <= x <= len(numbered):
                        out.append(numbered[x - 1])
                elif isinstance(x, str) and (x in on_list or x in accept):
                    out.append(x)
            return out

        async def scope_domain_files(d):
            """Scope ONE domain, a chunk of the candidate pool per call.

            A chunk that fails falls back to all of that chunk's files, so a
            failure degrades to "audit more" rather than dropping coverage.
            Only when every chunk fails does the domain get the whole pool.
            """
            _name = d.get("name", "unknown")
            if len(_scope_chunks) <= 1:
                return await scope_domain_chunk(d, _candidate_files, _name)
            parts = await asyncio.gather(*[
                scope_domain_chunk(d, chunk, f"{_name} [part {k + 1}/{len(_scope_chunks)}]")
                for k, chunk in enumerate(_scope_chunks)])
            picked = list(dict.fromkeys(f for part in parts for f in part))
            print(f"    {_name}: scoped to {len(picked)} of "
                  f"{len(_candidate_files)} candidate file(s) in "
                  f"{len(_scope_chunks)} part(s)", flush=True)
            return picked

        async def scope_domain_chunk(d, _chunk_files, _name, _depth=0):
            """Ask the model which of _chunk_files belong to ONE domain.

            Returns a validated list. An answer that cannot be read is asked
            again for each half of the list (see _halves); any other failure
            falls back to all of _chunk_files.
            """
            async def _halves(why):
                # THE ANSWER IS A LIST OF PATHS, AND IT RAN OUT OF ROOM. On
                # a 17k-file gateway (2026-12-15) two chunks of 352 candidates
                # answered 39-46k characters, were cut off at the output
                # limit, and sent all 352 files to their domain. Half the
                # list gives half the answer; twice down (352 -> 176 -> 88)
                # before giving up and keeping the piece whole.
                if _depth >= 2 or len(_chunk_files) < 40:
                    print(f"    {_name}: scoping {why} — falling back to all "
                          f"{len(_chunk_files)} candidate files", flush=True)
                    return list(_chunk_files)
                _mid = len(_chunk_files) // 2
                print(f"    {_name}: scoping {why} — asking again for each half of its "
                      f"{len(_chunk_files)} candidate files", flush=True)
                _a, _b = await asyncio.gather(
                    scope_domain_chunk(d, _chunk_files[:_mid], _name + "a", _depth + 1),
                    scope_domain_chunk(d, _chunk_files[_mid:], _name + "b", _depth + 1))
                return list(dict.fromkeys(list(_a) + list(_b)))
            # NUMBERED, AND ANSWERED BY NUMBER. A list of paths is long to
            # write back: on a 17k-file gateway (2026-12-17) a chunk of 349 candidates
            # answered 44k characters and ran out of room. A number is a few
            # characters, so the answer is about a tenth as long.
            _candidates_block = "\n".join(f"{_i}. {_f}" for _i, _f in enumerate(_chunk_files, 1))
            _reqs = _requirements_block(d.get('asvs_sections', []))
            _prompt = f"""You are scoping which source files an auditor must read for ONE security domain.

## Domain
Name: {_name}
Description: {d.get('description', '')}
Context: {d.get('context', '')}
ASVS sections it covers: {', '.join(d.get('asvs_sections', []) or [])}
{("What those requirements say:" + chr(10) + _reqs + chr(10)) if _reqs else ""}
## Candidate files (the codebase's security-relevant files), numbered
{_candidates_block}

## Instructions
Select ONLY the candidate files an auditor would need to read to assess THIS
domain. Be inclusive enough that no relevant implementation is missed, but do
not select files that are unrelated to this domain -- selecting everything
defeats the purpose and makes the audit read the whole codebase for every
domain.

Answer with the NUMBERS of the candidate files, not their paths.

Return ONLY a JSON object:
{{"files": [3, 17, 42]}}"""

            async with _scope_sem:
                try:
                    result, _ = await call_llm(
                        provider=_scope["provider"], model=_scope["model"],
                        messages=[{"role": "user", "content": _prompt}],
                        parameters=_scope["params"],
                        timeout=_scope["timeout"], **_stream_kw(_scope))
                except Exception as e:
                    print(f"    {_name}: scoping FAILED ({type(e).__name__}) — "
                          f"falling back to all {len(_chunk_files)} "
                          f"candidate files", flush=True)
                    return list(_chunk_files)

                # No JSON at all is almost always thinking that used the whole
                # output budget (gemma4-26b, run 2026-12-08: 3 domains fell
                # back to every candidate file and their bundles hit the batch
                # cap). Falling back costs hours downstream; one retry with
                # thinking off costs one short call.
                if (not re.search(r'\{[\s\S]*\}', result or "")
                        and "reasoning_effort" in (_scope["params"] or {})):
                    print(f"    {_name}: scoping returned no JSON — retrying "
                          f"once with thinking off", flush=True)
                    _scope_nt = tier("MEDIUM", max_tokens=SCOPE_MAX_TOKENS,
                                     timeout=SCOPE_TIMEOUT, reasoning_effort="none")
                    try:
                        result, _ = await call_llm(
                            provider=_scope_nt["provider"], model=_scope_nt["model"],
                            messages=[{"role": "user", "content": _prompt}],
                            parameters=_scope_nt["params"],
                            timeout=_scope_nt["timeout"], **_stream_kw(_scope_nt))
                    except Exception as e:
                        print(f"    {_name}: no-think scoping retry FAILED "
                              f"({type(e).__name__})", flush=True)
                        result = ""

            raw_match = re.search(r'\{[\s\S]*\}', result or "")
            if not raw_match:
                return await _halves("returned no JSON")

            raw = raw_match.group()
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                repaired = _repair_truncated_json(raw)
                if repaired is None:
                    return await _halves("JSON unparseable")
                try:
                    parsed = json.loads(repaired)
                except json.JSONDecodeError:
                    return await _halves("JSON unrepairable")

            requested = parsed.get("files", []) if isinstance(parsed, dict) else []
            if not isinstance(requested, list):
                requested = []
            # Numbers name candidates; a path is still accepted, validated
            # against all_files exactly as the original scoping did.
            valid = list(dict.fromkeys(_pick_paths(requested, _chunk_files, all_files)))
            dropped = len(requested) - len(valid)
            if dropped > 0:
                print(f"    {_name}: dropped {dropped} number(s) or path(s) not on the list",
                      flush=True)
            if not valid:
                print(f"    {_name}: scoping selected no valid files — falling "
                      f"back to all {len(_chunk_files)} candidate files",
                      flush=True)
                return list(_chunk_files)
            return valid

        if domains and _candidate_files:
            print(f"  Scoping {len(domains)} domain(s) against "
                  f"{len(_candidate_files)} candidate file(s) "
                  f"(model-side, {len(_scope_chunks)} call(s) per domain)...", flush=True)
            _scoped = await asyncio.gather(
                *[scope_domain_files(d) for d in domains]
            )
            for d, files in zip(domains, _scoped):
                d["files"] = files
        else:
            # No candidate files at all (classification produced nothing
            # usable). Leave files empty: bundle/audit treat an empty
            # includeFiles as "no filter -- scan the full primary namespace",
            # which is slower but never silently narrows the audit.
            for d in domains:
                d["files"] = []
            if domains:
                print("  WARNING: no candidate files to scope against; "
                      "domains will scan the full namespace", flush=True)

        # ---------------------------------------------------------------
        # Import-graph expansion of each domain's scope.
        #
        # Scoping can only choose files classification listed, and
        # classification summarizes rather than tags exhaustively: on run
        # 332fb14 it never listed app/server.py (the per-request session
        # check behind ASVS 7.4.2), app/blueprints/common.py, or the
        # app/get/* read handlers. Those files are one import away from files
        # scoping DID pick: server.py imports sessions.py, the blueprints
        # import common.py, the get handlers import principal/sessions.
        #
        # So each domain's scoped files seed a one-hop walk of the import
        # graph in both directions -- what the seed imports, and what imports
        # the seed. One hop, not more: in one project everything is two hops from
        # everything through a few hubs, and two hops grew the authorization
        # domain from 27 files to 190. Hubs (files imported by more than
        # HUB_FRACTION of source files, min HUB_MIN) are never walked into.
        #
        # Languages: Python (ast; absolute, relative and src-layout imports),
        # Java (imports resolved through each file's package declaration),
        # JS/TS (relative imports). Other files contribute no edges.
        #
        # Optional tuning (no required env): ASVS_DISCOVER_EXPAND=false turns
        # expansion off; ASVS_DISCOVER_EXPAND_HUB_FRACTION (0.05),
        # ASVS_DISCOVER_EXPAND_HUB_MIN (20), ASVS_DISCOVER_EXPAND_MAX_CANDIDATES
        # (120, neighbors offered per domain), ASVS_DISCOVER_EXPAND_FALLBACK_TOP
        # (15, neighbors kept if the selection call fails),
        # ASVS_DISCOVER_EXPAND_FACADE_MAX (80, facade-package modules offered
        # per domain), ASVS_DISCOVER_EXPAND_HOP2_MAX_DEGREE (8) and
        # ASVS_DISCOVER_EXPAND_HOP2_MAX (40) for the narrow second hop
        # (0 disables it), ASVS_DISCOVER_EXPAND_NAME_RECALL (true) and
        # ASVS_DISCOVER_EXPAND_NAME_MAX (1500) for name-based recall,
        # ASVS_DISCOVER_EXPAND_FEATURE_FLOOR (true) and
        # ASVS_DISCOVER_EXPAND_FLOOR_MAX (30) for the feature-sibling floor,
        # ASVS_DISCOVER_EXPAND_DOC_MAX (6, 0 disables) for documentation.
        #
        # A second model pass then chooses among the neighbors (see
        # expand_domain_files): the graph supplies recall, the model precision.
        # ---------------------------------------------------------------

        EXPAND_ENABLED = _env_flag("ASVS_DISCOVER_EXPAND", "true")
        EXPAND_HUB_FRACTION = float(os.environ.get("ASVS_DISCOVER_EXPAND_HUB_FRACTION", "0.05"))
        EXPAND_HUB_MIN = int(os.environ.get("ASVS_DISCOVER_EXPAND_HUB_MIN", "20"))
        EXPAND_MAX_CANDIDATES = int(os.environ.get("ASVS_DISCOVER_EXPAND_MAX_CANDIDATES", "120"))
        EXPAND_FALLBACK_TOP = int(os.environ.get("ASVS_DISCOVER_EXPAND_FALLBACK_TOP", "15"))
        EXPAND_FACADE_MAX = int(os.environ.get("ASVS_DISCOVER_EXPAND_FACADE_MAX", "80"))
        EXPAND_HOP2_MAX_DEGREE = int(os.environ.get("ASVS_DISCOVER_EXPAND_HOP2_MAX_DEGREE", "8"))
        EXPAND_HOP2_MAX = int(os.environ.get("ASVS_DISCOVER_EXPAND_HOP2_MAX", "40"))
        EXPAND_NAME_RECALL = _env_flag("ASVS_DISCOVER_EXPAND_NAME_RECALL", "true")
        EXPAND_NAME_MAX = int(os.environ.get("ASVS_DISCOVER_EXPAND_NAME_MAX", "1500"))
        EXPAND_FEATURE_FLOOR = _env_flag("ASVS_DISCOVER_EXPAND_FEATURE_FLOOR", "true")
        EXPAND_FLOOR_MAX = int(os.environ.get("ASVS_DISCOVER_EXPAND_FLOOR_MAX", "30"))
        EXPAND_DOC_MAX = int(os.environ.get("ASVS_DISCOVER_EXPAND_DOC_MAX", "6"))

        def _build_import_graph(files):
            """Return (fwd, rev, sources): path -> set of imported repo paths,
            path -> set of importing repo paths, and the set of source files
            considered. Resolution failures are simply missing edges."""
            import ast as _ast
            import posixpath as _pp
            fwd = {}
            py = [p for p in files if p.endswith(".py")]
            java = [p for p in files if p.endswith(".java")]
            js = [p for p in files if re.search(r"\.(m?js|cjs|jsx|ts|tsx)$", p)]
            sources = set(py) | set(java) | set(js)

            # --- Python: dotted-name index over every path suffix, so both
            # "pkg.mod" and "src.pkg.mod" resolve for a src/ layout.
            py_index = {}
            for p in py:
                parts = p[:-3].split("/")
                if parts[-1] == "__init__":
                    parts = parts[:-1]
                for i in range(len(parts)):
                    py_index.setdefault(".".join(parts[i:]), set()).add(p)

            def _py_resolve(name, importer):
                hits = py_index.get(name)
                if not hits:
                    return None
                if len(hits) == 1:
                    return next(iter(hits))
                top = importer.split("/")[0]
                near = [h for h in hits if h.split("/")[0] == top]
                return near[0] if len(near) == 1 else None      # ambiguous: no edge

            for p in py:
                src = files.get(p) or ""
                if len(src) > 1_000_000:
                    continue
                try:
                    tree = _ast.parse(src)
                except (SyntaxError, ValueError):
                    continue
                pkg = p[:-3].split("/")[:-1] if not p.endswith("__init__.py") else p.split("/")[:-1]
                out = set()
                for node in _ast.walk(tree):
                    names = []
                    if isinstance(node, _ast.Import):
                        names = [a.name for a in node.names]
                    elif isinstance(node, _ast.ImportFrom):
                        base = node.module or ""
                        if node.level:
                            up = pkg[: len(pkg) - (node.level - 1)] if node.level > 1 else pkg
                            base = ".".join(up + ([base] if base else []))
                        names = [f"{base}.{a.name}" if base else a.name for a in node.names] + [base]
                    for name in names:
                        comps = [c for c in name.split(".") if c]
                        for k in range(len(comps), 0, -1):        # longest resolvable prefix
                            hit = _py_resolve(".".join(comps[:k]), p)
                            if hit:
                                if hit != p:
                                    out.add(hit)
                                break
                if out:
                    fwd[p] = out

            # --- Java: fully-qualified class name -> path via package decl.
            fqcn, by_pkg = {}, {}
            for p in java:
                m = re.search(r"^\s*package\s+([\w.]+)\s*;", files.get(p) or "", re.M)
                pkgname = m.group(1) if m else ""
                cls = p.rsplit("/", 1)[-1][:-5]
                fqcn[f"{pkgname}.{cls}" if pkgname else cls] = p
                by_pkg.setdefault(pkgname, []).append(p)
            for p in java:
                out = set()
                for m in re.finditer(r"^\s*import\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;",
                                     files.get(p) or "", re.M):
                    name = m.group(1)
                    if name.endswith(".*"):
                        out.update(by_pkg.get(name[:-2], [])[:50])
                        continue
                    comps = name.split(".")
                    for k in range(len(comps), 0, -1):            # static imports trail a member
                        hit = fqcn.get(".".join(comps[:k]))
                        if hit:
                            out.add(hit)
                            break
                out.discard(p)
                if out:
                    fwd[p] = out

            # --- JS/TS: relative specifiers only.
            exts = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
                    "/index.ts", "/index.tsx", "/index.js", "/index.jsx")
            js_re = re.compile(r"""(?:from\s+|import\s+|require\(\s*|import\(\s*)['"](\.{1,2}/[^'"]+)['"]""")
            for p in js:
                out = set()
                d = _pp.dirname(p)
                for m in js_re.finditer(files.get(p) or ""):
                    base = _pp.normpath(_pp.join(d, m.group(1)))
                    for e in exts:
                        if base + e in files:
                            out.add(base + e)
                            break
                out.discard(p)
                if out:
                    fwd[p] = out

            rev = {}
            for a, bs in fwd.items():
                for b in bs:
                    rev.setdefault(b, set()).add(a)
            return fwd, rev, sources

        _FACADE_ENTRY = ("__init__.py", "index.ts", "index.tsx", "index.js", "index.jsx")

        def _import_neighbors(seed, fwd, rev, hubs, sources):
            """One-hop neighbors of `seed`, implementation only, hubs skipped,
            ranked by how many seed files they connect to -- followed by the
            modules of any FACADE package the seed imports, then a narrow
            second hop out of the low-degree candidates.

            A facade is a hub that is a package entry point (a Python
            __init__.py, a JS/TS index file) -- e.g. app/storage/__init__.py,
            imported by 114 files. Callers reach the real code (the storage
            writers) through it at runtime, so the import graph never links
            caller to writer, and the hub itself must not be walked or it
            floods the scope. Instead the package's own modules are offered as
            candidates, and the second pass picks the relevant ones. On one project
            332fb14, the authorization seed reached 1 of 22 storage writers by
            import alone.

            Returns (ordered list, {path: [reason, ...]})."""
            seed = set(seed)
            score, why = {}, {}
            for f in seed:
                for n, rel in ([(x, "imported by") for x in fwd.get(f, ())]
                               + [(x, "imports") for x in rev.get(f, ())]):
                    if n in seed or n in hubs or _is_non_implementation(n):
                        continue
                    score[n] = score.get(n, 0) + 1
                    if len(why.setdefault(n, [])) < 2:
                        why[n].append(f"{rel} {f}")
            ordered = sorted(score, key=lambda x: (-score[x], x))[:EXPAND_MAX_CANDIDATES]

            # Facade packages imported by the seed, most-imported first.
            facade_users = {}
            for f in seed:
                for h in fwd.get(f, ()):
                    if h in hubs and h.rsplit("/", 1)[-1] in _FACADE_ENTRY:
                        facade_users.setdefault(h, []).append(f)
            taken = set(ordered) | seed
            facade = []
            for h in sorted(facade_users, key=lambda x: (-len(facade_users[x]), x)):
                pkg_dir = h.rsplit("/", 1)[0] + "/" if "/" in h else ""
                pkg = pkg_dir.rstrip("/") or "."
                for m in sorted(x for x in sources if x.startswith(pkg_dir)):
                    if len(facade) >= EXPAND_FACADE_MAX:
                        break
                    if m == h or m in taken or m in hubs or _is_non_implementation(m):
                        continue
                    facade.append(m)
                    taken.add(m)
                    why[m] = [f"module of {pkg}, a package imported by "
                              f"{facade_users[h][0]}"
                              + (f" and {len(facade_users[h]) - 1} other(s)"
                                 if len(facade_users[h]) > 1 else "")]

            # NARROW SECOND HOP. One more hop, but only out of first-level
            # candidates with few connections (degree: non-hub implementation
            # neighbors, at most EXPAND_HOP2_MAX_DEGREE). A file that imports
            # or is imported by only a handful of others is usually a specific
            # mechanism, so its neighbors are specific too; a busy file's
            # neighbors are the whole repo. On one project 332fb14 this is how the file
            # handling domain reaches app/tasks/quarantine.py (it imports
            # app/archives.py, degree 3) and app/detection.py (imported by
            # app/storage/writers/revision.py, degree 8) -- code the upload
            # handler reaches through a task queue, not an import -- while
            # app/tasks/__init__.py (degree 40) is not walked.
            def _degree(x):
                return sum(1 for n in (fwd.get(x, set()) | rev.get(x, set()))
                           if n not in hubs and not _is_non_implementation(n))

            hop2 = []
            if EXPAND_HOP2_MAX > 0:
                first = set(ordered) | set(facade)
                taken = first | seed
                score2, via = {}, {}
                for f in sorted(first):
                    if _degree(f) > EXPAND_HOP2_MAX_DEGREE:
                        continue
                    for n, rel in ([(x, "imported by") for x in fwd.get(f, ())]
                                   + [(x, "imports") for x in rev.get(f, ())]):
                        if n in taken or n in hubs or _is_non_implementation(n):
                            continue
                        score2[n] = score2.get(n, 0) + 1
                        via.setdefault(n, f"{rel} {f} (itself a candidate)")
                hop2 = sorted(score2, key=lambda x: (-score2[x], x))[:EXPAND_HOP2_MAX]
                for n in hop2:
                    why[n] = [via[n]]
            return ordered + facade + hop2, why

        # NAME-BASED RECALL. Some code is connected to a domain by no import
        # at all: reached through a task queue, a registry, a dispatch table
        # keyed by an enum. The graph cannot see those links, but a path often
        # names what the code does -- app/tasks/quarantine.py, app/archives.py,
        # app/detection.py for file handling. So the second pass also sees the
        # repo's remaining implementation files as bare paths, in a separate
        # list, and may pick any whose name clearly matches the domain.
        #
        # Source files only (no tests, docs, stubs, migrations or hubs), not
        # already in scope or on the import-candidate list. On one project that is
        # about 330 paths, ~2k tokens; a path costs ~7 tokens, so the default
        # cap of 1500 is ~10k. Above EXPAND_NAME_MAX (large repos),
        # only files in directories adjacent to the domain's own are offered.
        _NAME_CODE = re.compile(r"\.(py|java|kt|scala|go|rs|rb|php|js|mjs|cjs|jsx|ts|tsx"
                                r"|c|cc|cpp|h|hpp|cs|swift|sh)$")

        def _name_recall(seed, taken, hubs):
            import posixpath as _pp
            seed = set(seed)
            pool = [p for p in all_files
                    if _NAME_CODE.search(p) and p not in seed and p not in taken
                    and p not in hubs and not _is_non_implementation(p)
                    and not re.search(r"(^|/)(migrations?|alembic)/", p)]
            if len(pool) > EXPAND_NAME_MAX:
                # Keep files near the domain's own: directories holding seed
                # files, ranked by how many, then directories one step away.
                # Ordering matters, not just filtering -- a plain alphabetical
                # cut drops app/tasks/quarantine.py behind dozens of app/*
                # paths. This is a heuristic for large repos only; below the cap
                # every path is offered.
                density = {}
                for x in seed:
                    density[_pp.dirname(x)] = density.get(_pp.dirname(x), 0) + 1
                dirs = set(density)
                parents = {_pp.dirname(x) for x in dirs} | dirs
                near = [p for p in pool
                        if _pp.dirname(p) in dirs or _pp.dirname(_pp.dirname(p)) in parents]
                # Directories holding more of the domain's own files first.
                pool = sorted(near, key=lambda p: (-density.get(_pp.dirname(p), 0), p))
                return pool[:EXPAND_NAME_MAX]
            return sorted(pool)

        # FEATURE-SIBLING FLOOR. The second pass is inconsistent about what it
        # keeps: for essentially the same authorization domain it kept 92 of
        # 128 candidates on run d8ffc63's first pass and 14 of 183 on its
        # rerun, dropping app/storage/writers/keys.py -- the writer behind the
        # July 1 run's 8.2.2 finding -- and every app/get/* read handler.
        #
        # Selection noise should not be able to drop a feature's other layers.
        # Most codebases are layered by feature: app/post/keys.py,
        # app/get/keys.py, app/shared/keys.py, app/storage/writers/keys.py are
        # the keys feature's handler, view, service and writer; in Java,
        # KeyController / KeyService / KeyRepository. So when a seed file names
        # a feature, the other files named for that feature are always kept.
        #
        # An import-strength floor was tried first and does not work here: the
        # handlers reach writers through the app.storage facade, so
        # writers/keys.py has no import link to the seed at all, and the
        # strongest links are package plumbing. Names capture the layering the
        # imports hide. On one project, from this rerun's authorization core, the floor
        # adds 9 files: get/keys.py, get/tokens.py, get/user.py, shared/*,
        # storage/writers/keys.py, tasks/keys.py, app/user.py.
        #
        # Stems are the lowercase basename without extension, separators or a
        # layer suffix (controller, service, repository, handler, writer, ...).
        # Generic stems (__init__, utils, config, api, admin, ...) never count.
        _GENERIC_STEMS = {
            "__init__", "index", "main", "app", "util", "utils", "common", "base",
            "core", "models", "model", "types", "constants", "config", "settings",
            "errors", "exceptions", "helpers", "helper", "api", "admin", "test",
            "tests", "schema", "db", "log", "cli", "init", "server"}
        _STEM_SUFFIX = re.compile(
            r"(controller|serviceimpl|service|impl|repository|repo|dao|handlers|handler"
            r"|resource|manager|writer|reader|views|view|routes|router)$")

        def _feature_stem(path):
            import posixpath as _pp
            base = _pp.basename(path).rsplit(".", 1)[0].lower()
            base = re.sub(r"[_\-]", "", base)
            return _STEM_SUFFIX.sub("", base) or base

        def _feature_siblings(seed, hubs, sources):
            seed = set(seed)
            stems = {_feature_stem(x) for x in seed} - _GENERIC_STEMS
            if not stems:
                return []
            sibs = [x for x in sources
                    if x not in seed and x not in hubs and not _is_non_implementation(x)
                    and _feature_stem(x) in stems]
            return sorted(sibs)[:EXPAND_FLOOR_MAX]

        # DOCUMENTATION FOR DOCUMENTATION REQUIREMENTS. Docs are excluded from
        # the candidate pool so they stop taking the slots code needs -- but
        # many ASVS requirements are ABOUT documentation ("Verify that
        # application documentation defines ..."), and a whole class of
        # finding is the documentation contradicting the code. On run d8ffc63
        # the 8.2.1 analysis saw the authorization cache TTL in code (600s)
        # and even recommended documenting it, but never saw
        # the doc stating 300s -- a mismatch an earlier
        # run reported. The security profile summarizes the docs;
        # specifics like "300 seconds" do not survive a summary.
        #
        # So a domain with at least one requirement mentioning documentation
        # gets the project's docs offered to the second pass as a third list,
        # paths only; the model picks the ones describing this domain's
        # controls, up to EXPAND_DOC_MAX (6). the main repo's app/docs alone is ~78k
        # tokens, so offering all of them for inclusion is not an option.
        _DOC_REQ = re.compile(r"\bdocument(?:ation|ed|s)?\b", re.I)
        _DOC_FILE = re.compile(r"\.(md|rst|adoc|txt)$", re.I)

        def _has_doc_requirements(sections):
            return any(_DOC_REQ.search(_req_text.get(sid, "")) for sid in sections or [])

        def _doc_candidates(seed):
            seed = set(seed)
            out = []
            for p in all_files:
                pl = p.lower()
                if p in seed or not _DOC_FILE.search(p):
                    continue
                if re.search(r"(^|/)(tests?|testing|node_modules|vendor)/", pl):
                    continue
                if pl.rsplit("/", 1)[-1] in ("license.txt", "notice.txt", "requirements.txt"):
                    continue
                out.append(p)
            return sorted(out)[:400]

        _graph = None
        if EXPAND_ENABLED and domains and any(d.get("files") for d in domains):
            try:
                _fwd, _rev, _sources = _build_import_graph(all_files)
                _hub_cut = max(EXPAND_HUB_MIN, int(EXPAND_HUB_FRACTION * max(len(_sources), 1)))
                _hubs = {f for f, imp in _rev.items() if len(imp) > _hub_cut}
                _graph = (_fwd, _rev, _hubs, _sources)
                _top_hubs = sorted(_hubs, key=lambda f: -len(_rev[f]))[:6]
                print(f"  Import graph: {len(_sources)} source files, "
                      f"{sum(len(v) for v in _fwd.values())} edges, {len(_hubs)} hub(s) "
                      f"(>{_hub_cut} importers) skipped: "
                      f"{', '.join(f'{h} ({len(_rev[h])})' for h in _top_hubs)}", flush=True)
            except Exception as e:  # expansion must never break discovery
                print(f"  WARNING: import graph failed ({type(e).__name__}: {e}); "
                      f"no expansion", flush=True)
                _graph = None

        def _parse_files_json(result):
            """The "files" list from a model reply, [] if it explicitly chose
            none, None if the reply is unusable."""
            m = re.search(r'\{[\s\S]*\}', result or "")
            if not m:
                return None
            raw = m.group()
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                repaired = _repair_truncated_json(raw)
                if repaired is None:
                    return None
                try:
                    parsed = json.loads(repaired)
                except json.JSONDecodeError:
                    return None
            if not isinstance(parsed, dict) or not isinstance(parsed.get("files", []), list):
                return None
            return parsed.get("files", [])

        async def expand_domain_files(d, seed, candidates, why, names=(), floor=(), docs=()):
            """Second scoping pass: which import neighbors does THIS domain need?

            The seed is always kept -- this pass can only ADD files, so it can
            never undo what scoping chose. On a failed or unusable reply the
            domain keeps its seed plus the EXPAND_FALLBACK_TOP most-connected
            neighbors: degraded, but not silently back to the narrow scope. An
            explicit empty selection is respected.

            Domain first in the prompt, then the lists: scoping measured
            better with the model knowing what it is choosing for before it
            reads the candidates.
            """
            _name = d.get("name", "unknown")
            names = [n for n in names if n not in set(candidates)]
            docs = [x for x in docs if x not in set(candidates) and x not in set(names)]
            _reqs = _requirements_block(d.get('asvs_sections', []))

            def _prompt_for(cands, nms, dcs):
                """The prompt for some of the lists, one numbering across
                them, and the numbered paths in that order."""
                numbered = list(cands) + list(nms) + list(dcs)
                k = 0
                cand_lines = []
                for c in cands:
                    k += 1
                    cand_lines.append(f"{k}. {c}   ({'; '.join(why.get(c, [])) or 'import neighbor'})")
                name_block = ""
                if nms:
                    rows = []
                    for n in nms:
                        k += 1
                        rows.append(f"{k}. {n}")
                    name_block = (
                        "\n\n## Other implementation files, by path only\n"
                        "No import connects these to the files in scope -- often because the\n"
                        "code is reached indirectly (a task queue, a registry, a dispatch\n"
                        "table). Include one only if its path clearly names something this\n"
                        "domain's requirements are about, such as a module named for the\n"
                        "mechanism under review.\n\n" + "\n".join(rows))
                doc_block = ""
                if dcs:
                    rows = []
                    for x in dcs:
                        k += 1
                        rows.append(f"{k}. {x}")
                    doc_block = (
                        "\n\n## Project documentation, by path only\n"
                        "This domain includes requirements about what the project's\n"
                        "documentation states, and whether the code matches it. Select the\n"
                        f"documents (at most {EXPAND_DOC_MAX}) that describe this domain's\n"
                        "controls -- the ones an auditor would compare against the code.\n\n"
                        + "\n".join(rows))
                prompt = f"""You are extending the file scope for ONE security domain of a security audit.

## Domain
Name: {_name}
Description: {d.get('description', '')}
Context: {d.get('context', '')}
ASVS sections it covers: {', '.join(d.get('asvs_sections', []) or [])}
{("What those requirements say:" + chr(10) + _reqs + chr(10)) if _reqs else ""}
## Already in scope for this domain
{chr(10).join(seed)}

## Additional candidates, numbered
Each file below is one import away from a file already in scope: it imports
one, or is imported by one. The note after each path says which.

{chr(10).join(cand_lines)}{name_block}{doc_block}

## Instructions
Select the additional candidates an auditor needs in order to verify THIS
domain's requirements -- typically where its checks are actually enforced:
request handlers, authentication and session hooks, authorization checks,
storage writers, input parsing. Leave out files unrelated to this domain.
Selecting none is acceptable if none apply.

Answer with the NUMBERS of the files you select (one numbering runs across all
the lists above), not their paths. Documentation picks count toward the
documentation limit only.

Return ONLY a JSON object:
{{"files": [3, 17, 42]}}"""
                return prompt, numbered

            async def _ask(cands, nms, dcs, depth=0):
                """Picked paths, or None when no usable answer came back.
                An answer that cannot be read is asked again for each half
                of every list, twice down: it most often ran out of room."""
                prompt, numbered = _prompt_for(cands, nms, dcs)
                async with _scope_sem:
                    try:
                        result, _ = await call_llm(
                            provider=_scope["provider"], model=_scope["model"],
                            messages=[{"role": "user", "content": prompt}],
                            parameters=_scope["params"],
                            timeout=_scope["timeout"], **_stream_kw(_scope))
                    except Exception as e:
                        print(f"    {_name}: expansion call failed ({type(e).__name__})",
                              flush=True)
                        return None
                requested = _parse_files_json(result)
                if requested is not None:
                    return _pick_paths(requested, numbered)
                if depth >= 2 or len(numbered) < 40:
                    return None
                print(f"    {_name}: expansion reply unusable -- asking again for each half "
                      f"of its {len(numbered)} candidates", flush=True)
                h = lambda xs: (list(xs)[:len(xs) // 2], list(xs)[len(xs) // 2:])
                (c1, c2), (n1, n2), (d1, d2) = h(cands), h(nms), h(dcs)
                a, b = await asyncio.gather(_ask(c1, n1, d1, depth + 1),
                                            _ask(c2, n2, d2, depth + 1))
                if a is None and b is None:
                    return None
                return list(a or []) + list(b or [])

            def _with_floor(files):
                out = list(files)
                added = [f for f in floor if f not in set(out)]
                if added:
                    print(f"      feature floor kept {len(added)}: "
                          f"{', '.join(added[:8])}" + (" ..." if len(added) > 8 else ""),
                          flush=True)
                return out + added

            def _fallback(reason):
                keep = candidates[:EXPAND_FALLBACK_TOP]
                print(f"    {_name}: expansion {reason} -- keeping seed plus the "
                      f"{len(keep)} most-connected neighbor(s)", flush=True)
                return _with_floor(list(seed) + [c for c in keep if c not in seed])

            cand_set, name_set, doc_set = set(candidates), set(names), set(docs)
            requested = await _ask(candidates, names, docs)
            if requested is None:
                return _fallback("reply unusable")
            allowed = cand_set | name_set | doc_set
            chosen = list(dict.fromkeys(f for f in requested if f in allowed and f not in seed))
            _doc_picks = [f for f in chosen if f in doc_set]
            chosen = [f for f in chosen if f not in doc_set] + _doc_picks[:max(0, EXPAND_DOC_MAX)]
            by_name = [f for f in chosen if f in name_set]
            by_doc = [f for f in chosen if f in doc_set]
            off_list = len([f for f in requested if f not in allowed])
            print(f"    {_name}: +{len(chosen) - len(by_name) - len(by_doc)} of {len(candidates)} "
                  f"import-neighbor candidate(s), +{len(by_name)} of {len(names)} by name"
                  + (f", +{len(by_doc)} of {len(docs)} doc(s)" if docs else "")
                  + f" (seed {len(seed)} -> {len(seed) + len(chosen)})"
                  + (f"; ignored {off_list} path(s) not on any list" if off_list else ""),
                  flush=True)
            if by_doc:
                print(f"      docs: {', '.join(by_doc)}", flush=True)
            if by_name:
                print(f"      by name: {', '.join(by_name[:10])}"
                      + (" ..." if len(by_name) > 10 else ""), flush=True)
            return _with_floor(list(seed) + chosen)

        if _graph:
            _jobs = []
            for d in domains:
                _seed = list(d.get("files", []) or [])
                if not _seed:
                    continue                                  # empty = full-namespace scan
                _cands, _why = _import_neighbors(_seed, *_graph)
                _names = (_name_recall(_seed, set(_cands), _graph[2])
                          if EXPAND_NAME_RECALL else [])
                _floor = (_feature_siblings(_seed, _graph[2], _graph[3])
                          if EXPAND_FEATURE_FLOOR else [])
                _docs = (_doc_candidates(_seed)
                         if EXPAND_DOC_MAX > 0 and _has_doc_requirements(d.get("asvs_sections"))
                         else [])
                if _cands or _names or _floor or _docs:
                    _jobs.append((d, _seed, _cands, _why, _names, _floor, _docs))
            if _jobs:
                print(f"  Expanding {len(_jobs)} domain(s) along imports "
                      f"(one selection call per domain)...", flush=True)
                _expanded = await asyncio.gather(
                    *[expand_domain_files(d, sd, c, w, n, fl, dc) for d, sd, c, w, n, fl, dc in _jobs])
                for (d, _, _, _, _, _, _), files in zip(_jobs, _expanded):
                    d["files"] = files

        for d in domains:
            print(f"    {d['name']}: {len(d.get('asvs_sections', []))} sections, {len(d.get('files', []))} files", flush=True)


        if not domains:
            return {"outputText": json.dumps({"error": "Failed to generate security domains"})}

        for domain in domains:
            line_count = 0
            for path in domain.get("files", []):
                if path in all_files:
                    line_count += len(all_files[path].split('\n'))
            domain["estimated_lines"] = line_count

        print(f"  Generated {len(false_positive_guidance)} false-positive patterns", flush=True)

        # =============================================================
        # Step 5: Assemble output
        # =============================================================
        domain_groups = {}
        for domain in domains:
            domain_groups[domain["name"]] = domain.get("asvs_sections", [])

        passes = []
        for domain in domains:
            passes.append({
                "name": domain["name"],
                "description": domain.get("description", ""),
                "asvs_sections": domain.get("asvs_sections", []),
                "files": domain.get("files", []),
                "domain_context": domain.get("context", ""),
                "estimated_lines": domain.get("estimated_lines", 0),
            })
        passes.sort(key=lambda p: p["estimated_lines"])

        pass_config = {
            "repository": repo_name,
            "architecture_summary": architecture.get("trust_model", ""),
            "framework": architecture.get("framework", ""),
            "language": architecture.get("language", ""),
            "total_files": len(all_files),
            "total_lines": total_lines,
            "passes": passes,
            "domain_groups": domain_groups,
            "false_positive_guidance": false_positive_guidance,
        }

        discovery_ns = data_store.use_namespace(f"discovery:{repo_name}")
        discovery_ns.set("pass_config", pass_config)
        discovery_ns.set("architecture", architecture)

        # Copies in memory (ASVS_MEMORY): the domain map, and the false-positive
        # guidance, each superseding this repo's last.
        if _memory() and repo_name != "unknown":
            _map_lines = [f"# Security domains of {repo_name}", "",
                          f"- Framework: {pass_config['framework'] or 'unknown'}",
                          f"- Language: {pass_config['language'] or 'unknown'}",
                          f"- Files: {pass_config['total_files']}, lines: {total_lines}", "",
                          "## Trust model", "", str(pass_config["architecture_summary"] or "(none)"), "",
                          "## Domains", ""]
            for p in passes:
                _map_lines.append(f"### {p['name']}")
                if p["description"]:
                    _map_lines.append(str(p["description"]))
                _map_lines.append(f"- ASVS sections: {', '.join(map(str, p['asvs_sections'])) or 'none'}")
                _map_lines.append(f"- Files ({len(p['files'])}): "
                                  + ", ".join(map(str, p["files"][:40]))
                                  + (" ..." if len(p["files"]) > 40 else ""))
                _map_lines.append("")
            await _remember(
                origin=f"asvs:domain-map:{repo_name}",
                summary=(f"How {repo_name} divides into security domains for an ASVS "
                         f"audit: {len(passes)} domains"),
                title=f"Security domains: {repo_name}",
                body="\n".join(_map_lines),
                kind="method",
                source=[f"https://github.com/{repo_name}"],
                model=MEDIUM["model"],
                replace=True,
            )
            if false_positive_guidance:
                _fp_lines = [f"# False-positive guidance for {repo_name}", ""]
                for g in false_positive_guidance:
                    _fp_lines.append("- " + (json.dumps(g, default=str) if not isinstance(g, str) else g))
                await _remember(
                    origin=f"asvs:fp-guidance:{repo_name}",
                    summary=(f"What looks like a vulnerability in {repo_name} but is "
                             f"not: {len(false_positive_guidance)} patterns"),
                    title=f"False-positive guidance: {repo_name}",
                    body="\n".join(_fp_lines),
                    kind="convention",
                    source=[f"https://github.com/{repo_name}"],
                    model=MEDIUM["model"],
                    replace=True,
                )

        print(f"\n=== Discovery complete ===", flush=True)
        print(f"Repository: {repo_name}", flush=True)
        print(f"Domains: {len(domains)}", flush=True)
        for p in passes:
            print(f"  {p['name']}: {len(p['asvs_sections'])} sections, {p['estimated_lines']} lines", flush=True)

        return {"outputText": json.dumps(pass_config, indent=2, default=str)}

    finally:
        await http_client.aclose()
