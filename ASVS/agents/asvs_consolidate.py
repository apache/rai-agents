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

# asvs_consolidate
#
# Reads per-section reports from GitHub, deduplicates findings within and
# across domains, and produces the final consolidated.md report and
# issues.md (one issue per actionable finding).
#
# Improvements over original:
#   - Phase 1 file reads now run in parallel (was sequential per file).
#     Saves ~30-90 sec per repo on Phase 1.
#   - Final consolidated.md and issues.md pushes run in parallel.
#   - extraction_semaphore raised 5 → 8; consolidation_semaphore 3 → 5
#     (Sonnet has plenty of headroom on Bedrock).
#
# Same I/O contract — drop-in replacement.

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx
async def run(input_dict, tools):
    mcpc = { url : RemoteMCPClient(remote_url = url) for url in tools.keys() }
    # Configure httpx with explicit timeouts, connection limits, and transport
    # retries. With 345 reports being fetched in Phase 1, the default httpx
    # client (5s read timeout, no connection pool limit, no retries) can
    # produce mid-request errors that stringify to empty and obscure the
    # actual failure cause. Match the asvs_push_github agent's posture.
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(connect=15.0, read=60.0, write=60.0, pool=60.0),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        transport=httpx.AsyncHTTPTransport(retries=3),
    )
    try:
        import json
        import os
        import re
        import ast

        # Extraction retry rounds, in seconds to wait before each, and when
        # too many reports are still unread to publish anything.
        EXTRACT_RETRY_WAITS = (30, 120, 300)

        def extraction_failure_verdict(total, failed):
            """Why the run must stop, or None. More than half of the reports
            unread is a broken run, not a result, however small the run."""
            if total and failed * 2 > total:
                return (f"{failed} of {total} reports could not be extracted, even after "
                        f"{len(EXTRACT_RETRY_WAITS)} retry rounds: not publishing a report "
                        f"built from the rest. Check the extraction model, then rerun "
                        f"consolidation (rerunAgent: asvs_consolidate).")
            return None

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

        def parse_llm_json(raw):
            """Parse JSON from LLM output with multiple fallbacks for common issues."""
            # 1. Standard JSON
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                pass

            # 2. Fix single-quoted keys/values (most common Sonnet issue)
            try:
                # Replace single quotes used as JSON delimiters with double quotes
                # This is naive but catches {'key': 'value'} patterns
                fixed = re.sub(r"(?<=[{,\[])\s*'([^']+)'\s*:", r' "\1":', raw)
                fixed = re.sub(r":\s*'([^']*)'", r': "\1"', fixed)
                # Fix trailing commas
                fixed = re.sub(r",\s*([}\]])", r"\1", fixed)
                return json.loads(fixed)
            except (json.JSONDecodeError, Exception):
                pass

            # 3. Python literal (handles True/False/None + single quotes)
            try:
                return ast.literal_eval(raw)
            except Exception:
                pass

            # 4. Last resort: strip non-JSON wrapper and retry
            try:
                # Sometimes Sonnet wraps JSON in markdown or extra text
                inner = re.search(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', raw)
                if inner:
                    return json.loads(inner.group())
            except Exception:
                pass

            raise json.JSONDecodeError("All parsing strategies failed", raw, 0)

        def _extract_finding_json(model_output):
            """Find a JSON object in the model's response that matches the extraction schema.

            The original extraction regex required the JSON to begin with one of
            {asvs_section, findings, asvs_status} as its FIRST key. Sonnet 4.5
            follows the prompt template literally, which lists "source_report"
            first — so the regex never matched and consolidation got 0 findings
            even when per-section reports clearly contained findings.

            This walks every balanced top-level {...} block in the response and
            returns the first one that parses as JSON AND contains any of the
            expected extraction-schema keys. Robust to:
              - any key ordering
              - markdown code fences (opening AND closing)
              - prose preamble or trailing text
              - nested braces inside string values (tracks string state)
              - multiple JSON blocks where only one matches the schema
              - trailing commas (lenient parse fallback)
              - JSON that isn't quite JSON (repair fallback, _repair_json_text):
                regex backslashes like \\d in remediation text, raw newlines
                and tabs inside strings, unescaped quotes inside strings. Gemma
                writes all three; strict json.loads rejects every one, and the
                section's findings were dropped from the report.
            """
            if not model_output:
                return None

            # Strip code fences (both opening AND closing)
            cleaned = re.sub(r'```(?:json|JSON)?\s*\n?', '', model_output)
            cleaned = cleaned.replace('```', '')

            obj = _scan_for_schema_json(cleaned)
            if obj is None and '{' in cleaned:
                obj = _scan_for_schema_json(
                    _repair_json_text(cleaned[cleaned.index('{'):]))
                if obj is not None:
                    print("(repaired malformed JSON) ", end="", flush=True)
            return obj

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

        def _json_problem(model_output):
            """Why a response held no usable JSON, for the log: the parser's
            complaint and the text around it, not the response's first 200
            characters, which are usually a perfectly good opening brace."""
            if not (model_output or "").strip():
                return "empty response"
            cleaned = re.sub(r'```(?:json|JSON)?\s*\n?', '', model_output).replace('```', '')
            start = cleaned.find('{')
            if start < 0:
                return f"no '{{' in {len(cleaned)} chars: {cleaned.strip()[:120]!r}"
            text = _repair_json_text(cleaned[start:])
            try:
                json.JSONDecoder().raw_decode(text)
            except json.JSONDecodeError as e:
                if e.pos >= len(text.rstrip()) - 1 or e.msg.startswith("Unterminated string"):
                    return (f"cut off: the JSON never closes ({len(cleaned)} chars, "
                            f"ends {cleaned.rstrip()[-80:]!r})")
                return (f"{e.msg} at line {e.lineno} col {e.colno}, even after "
                        f"repair: ...{text[max(0, e.pos - 80):e.pos + 40]!r}...")
            return "parsed, but no object with the extraction keys"

        def _scan_for_schema_json(cleaned):
            SCHEMA_KEYS = {
                'source_report', 'asvs_section', 'findings', 'asvs_status',
                'asvs_section_title', 'positive_controls',
            }

            n = len(cleaned)
            i = 0
            while i < n:
                if cleaned[i] != '{':
                    i += 1
                    continue
                depth = 0
                in_string = False
                escape = False
                end = -1
                for j in range(i, n):
                    ch = cleaned[j]
                    if escape:
                        escape = False
                        continue
                    if ch == '\\' and in_string:
                        escape = True
                        continue
                    if ch == '"':
                        in_string = not in_string
                        continue
                    if in_string:
                        continue
                    if ch == '{':
                        depth += 1
                    elif ch == '}':
                        depth -= 1
                        if depth == 0:
                            end = j + 1
                            break
                if end < 0:
                    return None  # Unbalanced braces from here on
                candidate = cleaned[i:end]
                try:
                    obj = json.loads(candidate)
                except json.JSONDecodeError:
                    # Lenient: strip trailing commas and retry
                    try:
                        lenient = re.sub(r',(\s*[}\]])', r'\1', candidate)
                        obj = json.loads(lenient)
                    except json.JSONDecodeError:
                        i = end
                        continue
                if isinstance(obj, dict) and (set(obj.keys()) & SCHEMA_KEYS):
                    return obj
                i = end

            return None

        import base64
        from datetime import date

        audit_date = date.today().strftime("%b %d, %Y")

        # =============================================================
        # Markdown HTML sanitizer
        # =============================================================
        def balance_code_fences(text):
            """Ensure ``` code fences are balanced within a single finding.

            Weaker models (observed on Gemma, 2026-07-30) sometimes emit a
            remediation with multiple code snippets and drop a closing ```
            between them: open ```python [code] <prose> open ```python [code]
            ``` ```. The unbalanced count makes every following finding render
            *inside* a code block until some later stray fence rebalances it --
            in the reported run, FINDING-010 through FINDING-016 were swallowed
            into one code block that only closed at FINDING-017.

            Fix per-finding, before sanitize/assembly, so one finding's bad
            fences can't leak into the next. Walk lines; a line whose stripped
            form starts with ``` toggles in/out of a fence. If the finding ends
            still open, append a closing ```. Can't perfectly reconstruct where
            the missing fence belonged, but guarantees the finding is
            self-contained and cannot corrupt the rest of the report; the common
            case (a single dropped closer at the end of a remediation) is fixed
            exactly.
            """
            if not text or "```" not in text:
                return text
            depth = 0
            for ln in text.split("\n"):
                if ln.lstrip().startswith("```"):
                    depth = 1 - depth
            if depth == 1:
                if not text.endswith("\n"):
                    text += "\n"
                text += "```"
            return text

        def sanitize_md_html(text):
            if not text:
                return text
            text = balance_code_fences(text)
            parts = re.split(r'(```[\s\S]*?```)', text)
            out = []
            for part in parts:
                if part.startswith('```'):
                    out.append(part)
                    continue
                stash = []
                def _stash(m):
                    stash.append(m.group(0))
                    return f'\x00IC{len(stash)-1}\x00'
                s = re.sub(r'`[^`\n]+`', _stash, part)
                # Convert <br> tags to comma-space before generic HTML escape.
                # Sonnet sometimes emits <br> inside table cells to vertically
                # stack multiple values (file lists, etc.). The generic escape
                # below would render them as literal "<br>" text in the output,
                # which is ugly; replacing with ", " produces a readable
                # single-line list. Both <br> and <br /> variants are handled.
                s = re.sub(r'<\s*br\s*/?\s*>', ', ', s, flags=re.IGNORECASE)
                s = re.sub(r'<(/?\w[^>]*)>', r'&lt;\1&gt;', s)
                for j, code in enumerate(stash):
                    s = s.replace(f'\x00IC{j}\x00', code)
                out.append(s)
            return ''.join(out)

        # =============================================================
        # Parse inputs
        # =============================================================
        input_text = input_dict.get("inputText", "")
        domain_groups_raw = input_dict.get("domainGroups", "")
        level = input_dict.get("level", "L3")
        severity_threshold = input_dict.get("severityThreshold", "")

        # Normalize level
        level = level.strip().upper()
        if level and not level.startswith("L"):
            level = f"L{level}"
        LEVEL_ORDER = {"L1": 1, "L2": 2, "L3": 3}
        max_level_num = LEVEL_ORDER.get(level, 3)

        # Redact tokens before any logging. GitHub PATs come in several
        # prefixes (github_pat_*, ghp_*, ghs_*, ghu_*, gho_*, ghr_*) and
        # may be tens of chars long. Replace with a fixed marker that
        # preserves visibility of the surrounding structure but never the
        # secret itself.
        def _redact_secrets(s):
            if not s:
                return s
            # GitHub tokens — redact value while keeping the prefix visible
            # so debug output is still useful.
            s = re.sub(r'\bgithub_pat_[A-Za-z0-9_]+', 'github_pat_<REDACTED>', s)
            s = re.sub(r'\bgh[psour]_[A-Za-z0-9_]+', lambda m: m.group(0)[:4] + '<REDACTED>', s)
            # Also handle our agents' "pat: <value>" / "token: <value>" /
            # "Authorization: Bearer <value>" line forms in case future
            # callers use a token format we don't recognize.
            s = re.sub(
                r'(?im)^(\s*(?:pat|token|authorization)\s*:\s*)\S+',
                r'\1<REDACTED>',
                s,
            )
            s = re.sub(
                r'(?i)(Bearer\s+)[A-Za-z0-9_\-\.]+',
                r'\1<REDACTED>',
                s,
            )
            return s

        # Useful for verifying input structure without leaking secrets.
        # Preview is bounded AND redacted; never log raw input.
        _preview = _redact_secrets(input_text[:500])
        print(f"DEBUG raw input (redacted): {repr(_preview)}", flush=True)
        lines = input_text.strip().split("\n")
        owner_repo = ""
        pat = ""
        directories_raw = ""
        output_directory = ""
        sections_raw = ""
        source_id = ""
        reports_namespace_arg = ""
        branch = ""
        failed_raw = ""
        coverage_raw = ""
        for line in lines:
            line = line.strip()
            if not line:
                continue
            if ":" in line:
                key, _, value = line.partition(":")
                key = key.strip().lower()
                value = value.strip()
                if key in ("owner/repo", "repo", "repository", "owner_repo"):
                    owner_repo = value
                elif key in ("pat", "token", "github_token", "personal_access_token"):
                    pat = value
                elif key in ("directories", "dirs", "paths", "directory", "dir", "path"):
                    directories_raw = value
                elif key in ("output", "output_directory", "output_dir"):
                    output_directory = value
                elif key in ("sections", "section_ids", "asvs_sections"):
                    sections_raw = value
                elif key in ("source", "source_id", "source_repo"):
                    source_id = value
                elif key in ("reports_namespace", "reportsnamespace", "report_namespace"):
                    reports_namespace_arg = value
                elif key == "branch":
                    branch = value
                elif key in ("failed", "failed_sections"):
                    failed_raw = value
                elif key == "coverage":
                    coverage_raw = value

        directories = [d.strip().strip("/") for d in directories_raw.split(",") if d.strip()]
        # Sections the orchestrator could not audit, "8.1.1=reason || ...".
        # They have no report, so nothing below would otherwise mention them.
        failed_reasons = {}
        for _it in failed_raw.split("||"):
            _sid, _, _why = _it.strip().partition("=")
            if _sid.strip():
                failed_reasons[_sid.strip()] = _why.strip() or "the audit failed"
        # Optional: list of section IDs (e.g. "1.2.1, 1.2.2, 2.1.1") that
        # constrain which per-section reports we'll read. When provided,
        # any file whose name doesn't match one of these section IDs is
        # skipped. This prevents stale reports from prior runs (left in
        # the same directory) from polluting consolidation.
        section_filter = set()
        if sections_raw:
            for s in sections_raw.split(","):
                s = s.strip()
                if s:
                    section_filter.add(s)

        if not owner_repo or not pat or not directories:
            parts = input_text.strip().split()
            tokens = [p.strip() for p in parts if p.strip()]
            if not owner_repo:
                for t in tokens:
                    if "/" in t and not t.startswith("/") and not t.startswith("ghp_") and "." not in t.split("/")[0]:
                        owner_repo = t
                        break
            if not pat:
                for t in tokens:
                    if t.startswith("ghp_") or t.startswith("github_pat_"):
                        pat = t
                        break

        assert owner_repo, "Could not parse owner/repo from input"
        assert pat, "Could not parse PAT from input"
        assert directories, "Could not parse directories from input"

        owner, repo = owner_repo.split("/", 1)

        if not output_directory:
            output_directory = "/".join(directories[0].split("/")[:-1])
        output_directory = output_directory.strip("/")

        # Output filenames — no level suffix
        consolidated_filename = "consolidated.md"
        issues_filename = "issues.md"

        print(f"Repository: {owner}/{repo}")
        print(f"Directories: {directories}")
        print(f"Level: {level}")
        print(f"Output: {output_directory}")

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

        AGENT_NAME = "asvs_consolidate"
        _resolved, _extras = _load_tiers(
            ("HEAVY", "MEDIUM"),
            ("ASVS_CONSOLIDATE_EXTRACT_TIMEOUT",
             "ASVS_CONSOLIDATE_EXTRACT_CONCURRENCY",
             "ASVS_CONSOLIDATE_MERGE_MAX_TOKENS",
             "ASVS_CONSOLIDATE_MERGE_TIMEOUT",
             "ASVS_CONSOLIDATE_CONSOLIDATION_CONCURRENCY",
             "ASVS_CONSOLIDATE_HEAVY_MAX_TOKENS",
             "ASVS_CONSOLIDATE_HEAVY_TIMEOUT",
             "ASVS_CONSOLIDATE_UTILITY_TIMEOUT"),
        )
        tier = _make_tier(_resolved)

        EXTRACT_TIMEOUT = int(_extras["ASVS_CONSOLIDATE_EXTRACT_TIMEOUT"])
        EXTRACT_CONCURRENCY = int(_extras["ASVS_CONSOLIDATE_EXTRACT_CONCURRENCY"])
        MERGE_MAX_TOKENS = int(_extras["ASVS_CONSOLIDATE_MERGE_MAX_TOKENS"])
        # Reports per merge call. A merge restates every finding it keeps, so
        # the binding constraint is the OUTPUT budget, not the input window;
        # smaller groups keep each answer inside it. 0 disables grouping.
        MERGE_MAX_REPORTS = max(1, int(os.environ.get("ASVS_CONSOLIDATE_MERGE_MAX_REPORTS", "10")))
        # Attempts per merge sub-group, including the first.
        MERGE_ATTEMPTS = max(1, int(os.environ.get("ASVS_CONSOLIDATE_MERGE_ATTEMPTS", "2")))
        # Findings per merge call: the answer restates each one.
        MERGE_MAX_FINDINGS = max(1, int(os.environ.get("ASVS_CONSOLIDATE_MERGE_MAX_FINDINGS", "12")))
        # Attempts per findings-rendering batch, including the first.
        RENDER_ATTEMPTS = max(1, int(os.environ.get("ASVS_CONSOLIDATE_RENDER_ATTEMPTS", "2")))
        MERGE_TIMEOUT = int(_extras["ASVS_CONSOLIDATE_MERGE_TIMEOUT"])
        CONSOLIDATION_CONCURRENCY = int(_extras["ASVS_CONSOLIDATE_CONSOLIDATION_CONCURRENCY"])
        HEAVY_MAX_TOKENS_OVERRIDE = int(_extras["ASVS_CONSOLIDATE_HEAVY_MAX_TOKENS"])
        HEAVY_TIMEOUT_OVERRIDE = int(_extras["ASVS_CONSOLIDATE_HEAVY_TIMEOUT"])
        UTILITY_TIMEOUT = int(_extras["ASVS_CONSOLIDATE_UTILITY_TIMEOUT"])

        # Tier handles. MEDIUM was "FAST" (extraction, merges, dedup),
        # HEAVY was the executive-summary call.
        #
        # NOTE ON HEAVY: this agent previously defined its own HEAVY params as
        # medium effort with a 128000 ceiling -- diverging from
        # audit/bundle's high/64000. That was drift, not a decision: this file
        # was missed when 128000 was cut to 64000 during the thinking-runaway
        # fix, and "medium" was the only HEAVY effort in the pipeline. It now
        # uses the shared HEAVY tier. If this call genuinely needs less effort,
        # add ASVS_CONSOLIDATE_HEAVY_REASONING rather than re-hardcoding.
        MEDIUM = tier("MEDIUM")
        HEAVY = tier("HEAVY")

        MEDIUM_CONTEXT_WINDOW = get_context_window(MEDIUM["provider"], MEDIUM["model"])
        HEAVY_CONTEXT_WINDOW = get_context_window(HEAVY["provider"], HEAVY["model"])
        # Merges are output-bound, so the platform budget only ever lowers
        # the window-based prompt limits here, never raises them.
        MEDIUM_BUDGET = input_budget(MEDIUM)
        MEDIUM_PROMPT_LIMIT = int(MEDIUM_CONTEXT_WINDOW * 0.80)
        if MEDIUM_BUDGET:
            MEDIUM_PROMPT_LIMIT = min(MEDIUM_PROMPT_LIMIT, MEDIUM_BUDGET)

        # The four large merge/report-generation calls share one shape:
        # MEDIUM tier with a raised output ceiling and a long timeout.
        _merge = tier("MEDIUM", max_tokens=MERGE_MAX_TOKENS, timeout=MERGE_TIMEOUT)

        # Extraction tier: base MEDIUM is 8192, which truncates multi-finding
        # sections mid-array (esp. with thinking on) -> the extractor sees
        # valid-but-unclosed JSON and drops the section. On the superset L1 run
        # this lost ~20 sections, leaving consolidation with almost nothing and
        # producing a near-empty report. Give extraction a larger cap. OPTIONAL
        # env (not fail-loud) so the fix deploys without a required config change;
        # override with ASVS_CONSOLIDATE_EXTRACT_MAX_TOKENS.
        _extract_mt_raw = os.environ.get("ASVS_CONSOLIDATE_EXTRACT_MAX_TOKENS", "").strip()
        try:
            EXTRACT_MAX_TOKENS = int(_extract_mt_raw) if _extract_mt_raw else 16384
        except ValueError:
            EXTRACT_MAX_TOKENS = 16384
        # Extraction copies findings out of a report into JSON: mechanical,
        # and the documented way this tier fails it is reasoning spending the
        # whole output budget and answering nothing, which then costs a second
        # call with thinking off. ASVS_CONSOLIDATE_EXTRACT_REASONING (default
        # none) sets it; "tier" keeps MEDIUM's own setting.
        _extract_reasoning = (os.environ.get("ASVS_CONSOLIDATE_EXTRACT_REASONING")
                              or "none").strip().lower()
        if _extract_reasoning == "tier":
            _extract = tier("MEDIUM", max_tokens=EXTRACT_MAX_TOKENS, timeout=EXTRACT_TIMEOUT)
        else:
            _extract = tier("MEDIUM", max_tokens=EXTRACT_MAX_TOKENS, timeout=EXTRACT_TIMEOUT,
                            reasoning_effort=_extract_reasoning)
        _extract_nothink = tier("MEDIUM", max_tokens=EXTRACT_MAX_TOKENS,
                                timeout=EXTRACT_TIMEOUT, reasoning_effort="none")

        dirs_key = "+".join(sorted(directories))
        extraction_ns = data_store.use_namespace(f"extraction:{owner}/{repo}/{dirs_key}")
        consolidation_ns = data_store.use_namespace(f"consolidation:{owner}/{repo}/{dirs_key}")

        GITHUB_API = "https://api.github.com"
        headers = {
            "Authorization": f"token {pat}",
            "Accept": "application/vnd.github.v3+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        repo_resp = await http_client.get(f"{GITHUB_API}/repos/{owner}/{repo}", headers=headers)
        repo_data = repo_resp.json()
        default_branch = repo_data.get("default_branch", "main")

        # ============================================================
        # PHASE 1: Read All Reports from CouchDB
        # ============================================================
        # Per-section reports were previously fetched from GitHub via
        # repos/{owner}/{repo}/contents/{dir}/{name}.md, requiring 345+
        # parallel HTTP calls under L3 load. Now they live in CouchDB
        # under reports_namespace_arg, keyed as "{pass_name}/{N.N.N.md}".
        # CouchDB reads are local, fast, and rate-limit-free.
        print("\n=== PHASE 1: Reading all reports ===")

        if not reports_namespace_arg:
            return {
                "outputText": "Error: reports_namespace not provided in input. "
                              "Caller (orchestrator) must pass `reports_namespace: ...` "
                              "so consolidate knows where to read per-section reports.",
            }

        reports = {}
        report_dirs = {}  # report_key -> pass-name it came from

        try:
            # Load the entire reports namespace in one shot via get_all()
            # rather than list_keys() + per-key get() inside the directory
            # loop below. With per-section reports under multiple passes,
            # a typical run had hundreds of sequential CouchDB calls here;
            # get_all() is one bulk fetch regardless of N. Memory cost is
            # bounded by the same data we were reading anyway, just held
            # together instead of trickling in.
            ns = data_store.use_namespace(reports_namespace_arg)
            all_data = ns.get_all() or {}
            all_keys = list(all_data.keys())
            print(f"  Namespace {reports_namespace_arg}: {len(all_keys)} keys total", flush=True)
        except Exception as e:
            return {
                "outputText": f"Error: failed to read reports namespace "
                              f"{reports_namespace_arg}: {type(e).__name__}: {e}"
            }

        for directory in directories:
            # Each `directory` is now a pass-name prefix within the
            # reports namespace (e.g. "all" or "l1"), not a GitHub path.
            print(f"\n  Reading reports for pass '{directory}'...")
            pass_keys = [k for k in all_keys if k.startswith(directory + "/")]
            # Filter to per-section reports only (matches NN.NN.NN.md form).
            # Excludes any non-conforming filename that may have been written
            # under the same prefix.
            report_keys = []
            for k in pass_keys:
                fname = k.rsplit("/", 1)[-1]
                if not re.match(r'^\d+(?:\.\d+){2,}\.md$', fname):
                    continue
                # If a section filter was provided, only keep files whose
                # section ID is in the audited set.
                if section_filter:
                    sec_id = fname[:-3]  # strip ".md"
                    if sec_id not in section_filter:
                        continue
                report_keys.append(k)

            print(f"  Found {len(report_keys)} report keys")

            for k in report_keys:
                try:
                    # Dict lookup from the upfront get_all() rather than
                    # a fresh CouchDB call per key. Same exception
                    # handling as before -- KeyError treated like the
                    # 'returned None' branch, since a missing key
                    # after the list_keys() check is the same anomaly
                    # that warning was guarding against.
                    content = all_data.get(k)
                    if content is None:
                        print(f"    WARNING: {k} returned None", flush=True)
                        continue
                    # Stored value is a markdown string. Tolerate dict-wrapped
                    # values for forward compatibility.
                    if isinstance(content, dict):
                        content = content.get("report") or content.get("content") or json.dumps(content)
                    fname = k.rsplit("/", 1)[-1]
                    reports[fname] = content
                    report_dirs[fname] = directory
                except Exception as e:
                    print(f"    WARNING: {k} read failed: {type(e).__name__}: {e}", flush=True)

        total_reports = len(reports)
        print(f"\nSuccessfully read {total_reports} reports")

        # ============================================================
        # PHASE 2: Extract Findings (Sonnet, parallel, checkpointed)
        # ============================================================
        print("\n=== PHASE 2: Extracting findings ===")

        EXTRACTION_PROMPT_TEMPLATE = """You are a security finding extractor. Given an ASVS audit report, extract ALL findings into structured JSON.

For each finding, capture:
- source_report: the report filename
- finding_id: the ID used in the source report
- severity: Critical/High/Medium/Low/Informational
- title: short descriptive title
- description: full description of the vulnerability. If the report quotes the
  vulnerable code, INCLUDE THAT EXCERPT VERBATIM inside a fenced code block as
  part of this field. Do not paraphrase code into prose. A fenced block must
  start on its own line and its closing ``` must have nothing after it -- never
  open a fence in the middle of a sentence. For a short expression named inside
  a sentence use single backticks instead.
- cwe: CWE identifier if mentioned
- asvs_section: the ASVS section being audited (e.g., "8.2.2")
- affected_files: list of objects with "file" and "line" keys
- recommended_remediation: the recommended fix. If the report provides corrected
  code, INCLUDE IT VERBATIM inside a fenced code block as part of this field. A
  file:line pointer is not a substitute for the code itself.
- positive_controls: list of any positive security controls noted

Also extract:
- asvs_status: overall status of this ASVS section, exactly one of:
    Pass    -- the requirement applies and the report found no issues with it
               (a report saying "No findings detected" while describing the
               controls that satisfy the requirement is a Pass)
    Partial -- the requirement is partly met; findings exist but some of it holds
    Fail    -- the requirement is not met
    N/A     -- ONLY when the report explicitly says the requirement does not
               apply to this application (for example, "not applicable: the
               application is not an OAuth authorization server")
  Having no findings is NOT a reason for N/A.
- asvs_section_title: the title/topic of this ASVS section if mentioned

If the report has NO findings, return an empty findings list but still set asvs_status.

CRITICAL OUTPUT REQUIREMENTS — read carefully:
1. Output ONLY a single raw JSON object. No prose before or after. No markdown code fences. No "Here is the JSON" preamble.
2. Your entire response must start with `{` and end with `}`.
3. The JSON object MUST include all of these top-level keys: source_report, asvs_section, asvs_section_title, asvs_status, findings, positive_controls.
4. Use double quotes for all keys and string values. No trailing commas.

JSON schema:
{
  "source_report": "filename.md",
  "asvs_section": "X.Y.Z",
  "asvs_section_title": "Title",
  "asvs_status": "Pass|Fail|Partial|N/A",
  "findings": [...],
  "positive_controls": [{"control": "description", "evidence": "where observed", "files": ["file:line"]}]
}"""

        # GUARDRAIL: failure-shape patterns that may appear in stored
        # per-section reports. These indicate the audit pipeline failed
        # for the section rather than producing a real audit. The LLM
        # extraction step, given such content, tends to silently return
        # `{"findings": [], "asvs_status": "N/A"}` because the failure
        # text doesn't look like findings. Detecting these patterns up
        # front lets us tag the section as ERROR and surface in the
        # quality check rather than burying the failure as fake-N/A.
        #
        # The patterns must match content produced by:
        #   asvs_bundle.py     all-batches-failed envelope, no-files envelope
        #   asvs_orchestrate.py  _parse_audit_output ERROR stubs
        _FAILURE_PATTERNS = (
            "**Status:** ERROR",                            # orchestrator stubs
            '"error": "All analysis batches failed"',       # raw bundle envelope
            '"error": "No files found in namespaces',       # raw bundle envelope
            "did not return per-section output",            # legacy stub (pre-guardrails)
            "Bundled audit produced no output",             # legacy stub
        )

        # PARTIAL COVERAGE IS NOT A PIPELINE FAILURE, AND IT IS NOT NOTHING.
        #
        # asvs_bundle marks every section of a bundle that lost a HEAVY batch.
        # The findings in such a report are real; what is unreliable is the
        # ABSENCE of findings, because some of the section's files were never
        # read. _FAILURE_PATTERNS above only knows total failures -- stubs with
        # no audit content -- so this marker fell through every check.
        #
        # On run 0cf3cf6 the marker was set on 203 of 343 sections and the
        # published report said "Pipeline-failure sections: 0" and carried no
        # caveat anywhere. The pipeline knew; the artifact did not say. That is
        # the difference between a run that can be shared and one that cannot,
        # and it is why this is tracked separately rather than folded into
        # _FAILURE_PATTERNS -- marking these sections ERROR would discard
        # findings that are perfectly good.
        _COVERAGE_PATTERNS = (
            "ANALYSIS INCOMPLETE",
        )

        def _detect_partial_coverage(content):
            """True when the section's own report says its coverage is partial."""
            if not content:
                return False
            if isinstance(content, dict):
                content = (content.get("report") or content.get("content") or "")
            return any(p in str(content)[:2000] for p in _COVERAGE_PATTERNS)

        def _detect_pipeline_failure(content):
            """Return (is_failure, marker_text) if the content looks like a
            pipeline-failure stub rather than a real audit report."""
            if not content:
                return False, None
            head = content[:1500]
            for pat in _FAILURE_PATTERNS:
                if pat in head:
                    return True, pat
            return False, None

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

        # The relevance filter's triage JSON for the reports it triaged, keyed
        # by report file name, with the hash of the report it belongs to.
        _structured_by_name = {}
        if reports_namespace_arg.startswith("audit-reports-filtered:"):
            _sns_name = "audit-reports-structured:" + reports_namespace_arg[len("audit-reports-filtered:"):]
            try:
                for _k, _v in (data_store.use_namespace(_sns_name).get_all() or {}).items():
                    if isinstance(_v, dict) and _v.get("extracted"):
                        _structured_by_name[_k.rsplit("/", 1)[-1]] = _v
                print(f"  {len(_structured_by_name)} triaged report(s) have the relevance "
                      f"filter's findings JSON ({_sns_name})", flush=True)
            except Exception as _se:
                print(f"  WARN: could not read {_sns_name} ({type(_se).__name__}); "
                      f"extracting every report", flush=True)
        _how = {"filter": 0, "empty": 0, "model": 0, "cached": 0}

        def _na_or_pass(content):
            """The verdict of a report with no findings, without a model."""
            m = re.search(r"\*\*ASVS Status:\*\*\s*([A-Za-z/ ]+?)\s*$", content or "", re.M)
            if m and m.group(1).strip():
                return m.group(1).strip()
            if re.search(r"\bnot applicable\b|\bdoes not apply\b|\bN/A\b", content or "", re.I):
                return "N/A"
            return "Pass"

        def _positive_controls_md(content):
            """Bullets under the report's positive-pattern headings."""
            out = []
            for hm in re.finditer(r"(?im)^\s{0,3}#{2,5}\s*(?:\*\*)?\s*positive (?:patterns|controls)\b[^\n]*$",
                                  content or ""):
                nxt = re.search(r"(?m)^\s{0,3}#{1,5}\s", content[hm.end():])
                block = content[hm.end(): hm.end() + nxt.start()] if nxt else content[hm.end():]
                for bm in re.finditer(r"(?m)^\s*[-*]\s+(.+)$", block):
                    line = bm.group(1).strip()
                    if re.match(r"(?i)\*?none|no positive", line):
                        continue
                    nm = re.match(r"\*\*(.+?)\*\*\s*:?\s*(.*)$", line)
                    name, rest = (nm.group(1), nm.group(2)) if nm else (line, "")
                    files = re.findall(r"[\w./-]+\.[A-Za-z]\w*:\d+", rest)
                    what = re.sub(r"\s*[\u2014-]+\s*`?[\w./-]+\.[A-Za-z]\w*:\d+`?\s*$", "", rest).strip()
                    out.append({"control": f"{name}: {what}".strip(": ") if what else name,
                                "evidence": ", ".join(files), "files": files})
            return out

        extraction_semaphore = asyncio.Semaphore(EXTRACT_CONCURRENCY)
        all_extracted = {}
        extraction_errors = []
        pipeline_failure_sections = []  # surfaced in Quality Checks
        partial_coverage_sections = []  # surfaced in Quality Checks + report
        # asvs_bundle's SECTION PARSE FAILED: the section's heading was not in
        # the bundle's analysis, so the report is the whole bundle's raw text.
        # Its findings are real and are extracted as usual; its verdict is
        # not, so the section is reported as Not determined.
        parse_failed_sections = []      # (report_key, section_id)

        # Bulk-load the extraction cache so each gather'd
        # extract_report coroutine can do a dict lookup instead of a
        # sync ns.get() that would block the agent thread's loop while
        # it runs. With ~50-100 reports per domain across multiple
        # passes, the old shape was hundreds of sequential CouchDB
        # reads at gather time.
        try:
            extraction_cache_all = extraction_ns.get_all() or {}
        except Exception as e:
            print(f"  WARN: extraction cache pre-load failed, falling back to per-key: {e}")
            extraction_cache_all = None

        async def extract_report(report_key, content):
            # GUARDRAIL: short-circuit pipeline-failure content before
            # the LLM extraction call. This both saves a Sonnet call per
            # failed section and ensures the failure is recorded as ERROR
            # rather than the LLM's default-N/A interpretation.
            if _detect_partial_coverage(content):
                import re as _re2
                _pm = _re2.search(r'(\d+\.\d+(?:\.\d+)?)\.md$', report_key)
                partial_coverage_sections.append(
                    (report_key, _pm.group(1) if _pm else report_key))
            if "SECTION PARSE FAILED \u2014 DO NOT READ AS CLEAN" in str(content or "")[:4000]:
                _pf = re.search(r'(\d+\.\d+(?:\.\d+)?)\.md$', report_key)
                _pf_entry = (report_key, _pf.group(1) if _pf else report_key)
                if _pf_entry not in parse_failed_sections:  # extract_report reruns on retry
                    parse_failed_sections.append(_pf_entry)
            is_failure, marker = _detect_pipeline_failure(content)
            if is_failure:
                # Derive a best-effort ASVS section ID from the report key
                # (e.g., "oauth_openid_integration/10.1.1.md" -> "10.1.1").
                import re as _re
                m = _re.search(r'(\d+\.\d+(?:\.\d+)?)\.md$', report_key)
                section_id = m.group(1) if m else report_key
                print(
                    f"  {report_key}: PIPELINE FAILURE detected "
                    f"(marker={marker!r}); short-circuit extraction",
                    flush=True,
                )
                synthetic = {
                    "source_report": report_key,
                    "asvs_section": section_id,
                    "asvs_section_title": "",
                    "asvs_status": "ERROR",
                    "findings": [],
                    "positive_controls": [],
                    "_pipeline_failure": True,
                    "_pipeline_failure_marker": marker,
                }
                pipeline_failure_sections.append((report_key, section_id, marker))
                return report_key, synthetic, None

            # Cache key includes content hash so re-running against an updated
            # report file produces fresh extraction. Without this, the same
            # filename in the same directory always hits the cache regardless
            # of whether the content changed (e.g., after a rerun-sections.sh
            # cycle or a bundle-mode re-audit producing new findings).
            import hashlib
            content_hash = hashlib.sha256((content or "").encode()).hexdigest()[:16]

            def _status_guard(extracted):
                # Same rule as the model path below: no findings and nothing in
                # the report saying the requirement does not apply is a Pass.
                if (not extracted.get("findings")
                        and str(extracted.get("asvs_status", "")).strip().upper() in ("N/A", "NA", "NOT APPLICABLE")
                        and not re.search(r"\bnot applicable\b|\bdoes not apply\b|\bN/A\b",
                                          content or "", re.I)):
                    extracted["asvs_status"] = "Pass"
                return extracted

            # The relevance filter already turned this report into JSON (the
            # report was rendered from it), so use that, if it is this report.
            _st = _structured_by_name.get(report_key)
            if _st and _st.get("md_sha") == hashlib.sha256((content or "").encode("utf-8")).hexdigest()[:16]:
                extracted = json.loads(json.dumps(_st["extracted"]))
                extracted["source_report"] = report_key
                _how["filter"] += 1
                return report_key, _status_guard(extracted), None

            # Nothing to extract from a report without findings: its verdict
            # and positive patterns are read from it directly. A report that
            # calls a requirement INCONCLUSIVE still goes to the model, which
            # decides the verdict.
            if (_SKIP_EMPTY and not _report_has_findings(content)
                    and not re.search(r"\bINCONCLUSIVE\b", content or "")):
                _sm = re.search(r"(\d+\.\d+\.\d+)\.md$", report_key)
                _how["empty"] += 1
                return report_key, _status_guard({
                    "source_report": report_key,
                    "asvs_section": _sm.group(1) if _sm else "",
                    "asvs_section_title": "",
                    "asvs_status": _na_or_pass(content),
                    "findings": [],
                    "positive_controls": _positive_controls_md(content),
                    "_from": "code",
                }), None
            # The prompt's fingerprint is part of the key too, so a changed
            # extraction prompt is not answered from results cached under the
            # old one (the bug class fixed as #26 in audit and bundle).
            _prompt_fp = hashlib.sha256((EXTRACTION_PROMPT_TEMPLATE + "|nf1").encode()).hexdigest()[:8]
            cache_key = f"{report_key}:{content_hash}:{_prompt_fp}"

            cached = extraction_ns.get(cache_key)
            if cached:
                print(f"  {report_key}: cached ({len(cached.get('findings', []))} findings)")
                _how["cached"] += 1
                return report_key, cached, None

            async with extraction_semaphore:
                print(f"  {report_key}: extracting...", end=" ", flush=True)
                # EXTRACTION_PROMPT_TEMPLATE is identical for every report (often
                # hundreds per scan); only the report varies. It goes as
                # cache_prefix and the message carries only the report.
                # llm_service joins them with "\n\n", the separator this
                # prompt always had, so non-caching models get identical bytes.
                messages = [
                    {"role": "user", "content": f"Source report: {report_key}\n\nReport content:\n{content}"}
                ]
                try:
                    result, _ = await call_llm(
                        provider=_extract["provider"], model=_extract["model"],
                        messages=messages, parameters=_extract["params"],
                        timeout=_extract["timeout"],
                        cache_prefix=EXTRACTION_PROMPT_TEMPLATE, **_stream_kw(_extract))
                    extracted = _extract_finding_json(result)
                    # Empty or unparseable + thinking on -> retry once with
                    # thinking disabled AND the raised extract cap. Handles both
                    # observed failure modes: empty output ('' when thinking ate
                    # the budget) and truncation (findings JSON cut at the cap).
                    if extracted is None and _extract["params"].get("reasoning_effort"):
                        try:
                            result2, _ = await call_llm(
                                provider=_extract_nothink["provider"],
                                model=_extract_nothink["model"],
                                messages=messages,
                                parameters=_extract_nothink["params"],
                                timeout=_extract_nothink["timeout"],
                                cache_prefix=EXTRACTION_PROMPT_TEMPLATE, **_stream_kw(_extract_nothink))
                            extracted2 = _extract_finding_json(result2)
                            if extracted2 is not None:
                                print("(recovered via no-think retry) ", end="", flush=True)
                                extracted = extracted2
                        except Exception:
                            pass
                    if extracted is None:
                        # Say what was wrong with it, not how it began.
                        print(f"WARNING: no JSON for {report_key}: {_json_problem(result)}")
                        return report_key, None, "No JSON in result"
                    extracted["source_report"] = report_key
                    # GUARDRAIL: "no findings" is not "not applicable". On run
                    # d8ffc63 extraction labeled well-reasoned Pass reports for
                    # 8.1.1-8.3.1 and 9.1.1-9.1.2 as N/A. The final table used
                    # the domain consolidation's statuses and said Pass, but the
                    # extracted status is the fallback whenever a domain's
                    # consolidation fails or omits a section. If there are no
                    # findings and nothing in the report says the requirement
                    # does not apply, it is a Pass.
                    if (not extracted.get("findings")
                            and str(extracted.get("asvs_status", "")).strip().upper() in ("N/A", "NA", "NOT APPLICABLE")
                            and not re.search(r"\bnot applicable\b|\bdoes not apply\b|\bN/A\b",
                                              content or "", re.I)):
                        print("(status N/A -> Pass: no findings and no not-applicable "
                              "statement in the report) ", end="", flush=True)
                        extracted["asvs_status"] = "Pass"
                    # A report with no findings goes to the model only to settle
                    # an INCONCLUSIVE verdict, never to grow findings. Run C,
                    # 2026-12-10: 1.2.2.md said "No findings detected" with 0 in
                    # every severity row, but its verdict line mentioned a
                    # return_to concern; extraction made it a High finding with
                    # no file and no remediation, which the report's own
                    # controls list (_safe_return_path: path-only) contradicts.
                    if extracted.get("findings") and not _report_has_findings(content):
                        print(f"(dropped {len(extracted['findings'])} finding(s) the model "
                              f"read into a report that has none) ", end="", flush=True)
                        extracted["findings"] = []
                    extraction_ns.set(cache_key, extracted)
                    _how["model"] += 1
                    print(f"{len(extracted.get('findings', []))} findings, status: {extracted.get('asvs_status', '?')}")
                    return report_key, extracted, None
                except Exception as e:
                    print(f"ERROR: {e}")
                    return report_key, None, str(e)

        extraction_results = await asyncio.gather(*[
            extract_report(rk, content) for rk, content in reports.items()
        ])
        for rk, extracted, error in extraction_results:
            if extracted:
                all_extracted[rk] = extracted
            elif error:
                extraction_errors.append(rk)

        # Retry what failed, waiting longer each round: an immediate retry
        # lands in the same outage. Run gateway@9445a24 lost 205 of
        # 210 extractions to 40 minutes without its model and retried at
        # once, into the same outage.
        for _round, _wait in enumerate(EXTRACT_RETRY_WAITS, start=1):
            if not extraction_errors:
                break
            print(f"\nRetrying {len(extraction_errors)} failed extractions in {_wait}s "
                  f"(round {_round} of {len(EXTRACT_RETRY_WAITS)})...", flush=True)
            await asyncio.sleep(_wait)
            retry_results = await asyncio.gather(*[
                extract_report(rk, reports[rk]) for rk in list(extraction_errors)
            ])
            for rk, extracted, error in retry_results:
                if extracted:
                    all_extracted[rk] = extracted
                    extraction_errors.remove(rk)

        # Most of the reports unread is not a result: publishing it reads
        # as a clean audit with a handful of findings. Stop instead; the
        # audit's reports stay, and a rerun of consolidation picks them up.
        _lost = extraction_failure_verdict(len(reports), len(extraction_errors))
        if _lost:
            raise RuntimeError(_lost)

        # ONE SPELLING PER SEVERITY. The relevance filter's JSON says "LOW",
        # "MEDIUM", "INFO"; the model extraction says "Low". Every table below
        # counts exact keys, so on run a Python serving repo 71 of 112 findings were
        # missing from the severity table (41 shown), sorted after the
        # Informational ones, and fell into the "rendered without narrative
        # formatting" section because no severity subsection claimed them.
        _SEV_CANON = {"critical": "Critical", "crit": "Critical", "high": "High",
                      "medium": "Medium", "med": "Medium", "moderate": "Medium",
                      "low": "Low", "info": "Informational",
                      "informational": "Informational", "information": "Informational",
                      "none": "Informational"}

        def _canon_sev(v, default="Medium"):
            _k = re.sub(r"[^a-z]", "", str(v or "").lower())
            return _SEV_CANON.get(_k, default)

        # NO CRITICAL FROM A MODEL. Nothing in the pipeline confirms a
        # finding, so Critical -- "drop everything" -- is a person's call.
        # A finding the audit rated Critical is reported as High, with a
        # note saying the audit asked for Critical, for a reviewer to raise.
        def _cap_sev(fd):
            sv = _canon_sev(fd.get("severity"))
            if sv == "Critical":
                fd["model_severity"] = "Critical"
                sv = "High"
            fd["severity"] = sv

        for _ex in all_extracted.values():
            for _fd in _ex.get("findings", []) or []:
                if isinstance(_fd, dict):
                    _cap_sev(_fd)

        total_extracted = sum(len(v.get("findings", [])) for v in all_extracted.values())
        print(f"\nTotal extracted findings: {total_extracted}")
        print(f"  Reports read: {_how['filter']} from the relevance filter's JSON, "
              f"{_how['empty']} without findings (no model call), {_how['model']} "
              f"extracted by the model, {_how['cached']} from the extraction cache",
              flush=True)

        # ============================================================
        # PHASE 2.5: Enrich with ASVS requirement context
        # ============================================================
        print("\n=== Loading ASVS requirement context ===")

        asvs_ns = data_store.use_namespace("asvs")
        ASVS_PREFIX = "asvs:"

        all_asvs_ids = set()
        for extracted in all_extracted.values():
            section = extracted.get("asvs_section", "")
            if section:
                all_asvs_ids.add(section)
            for finding in extracted.get("findings", []):
                s = finding.get("asvs_section", "")
                if s:
                    all_asvs_ids.add(s)

        asvs_context = {}
        chapters_cache = {}
        sections_cache = {}

        for req_id in sorted(all_asvs_ids):
            req = asvs_ns.get(f"{ASVS_PREFIX}requirements:{req_id}")
            if not req:
                continue
            section_id = req.get("section_id", "")
            chapter_id = req.get("chapter_id", "")
            if section_id and section_id not in sections_cache:
                sections_cache[section_id] = asvs_ns.get(f"{ASVS_PREFIX}sections:{section_id}")
            if chapter_id and chapter_id not in chapters_cache:
                chapters_cache[chapter_id] = asvs_ns.get(f"{ASVS_PREFIX}chapters:{chapter_id}")
            sec = sections_cache.get(section_id) or {}
            ch = chapters_cache.get(chapter_id) or {}
            asvs_context[req_id] = {
                "req_description": req.get("req_description", ""),
                "level": req.get("level"),
                "section_name": sec.get("section_name", ""),
                "section_description": sec.get("description", ""),
                "chapter_name": ch.get("chapter_name", ""),
                "control_objective": ch.get("control_objective", ""),
            }

        print(f"  Loaded ASVS context for {len(asvs_context)} requirements")

        # THE SPEC VERSION, FROM ONE PLACE.
        #
        # Nothing used to supply it. The executive-summary prompt asked the
        # model for an "ASVS Level" row and the model filled a version in from
        # training data -- "v4.0" -- while the chapter names on the same page
        # came from the data store and were v5. A reviewer caught the two
        # disagreeing inside one report, which is the kind of error that costs
        # a reader their trust in everything else on the page.
        #
        # Resolved here, pinned into the prompt below, and used for the CVSS++
        # annotation line, so the three cannot drift apart again.
        ASVS_SPEC_VERSION = (os.environ.get("ASVS_SPEC_VERSION") or "5.0.0").strip() or "5.0.0"
        # Cheap consistency check against the data actually loaded: ASVS 4.x
        # stops at chapter V14, 5.0 goes to V17. A version string that
        # disagrees with the loaded chapters means asvs_load_data and this
        # setting are out of step, and the report would state a version it is
        # not auditing against.
        _ch_nums = []
        for _cid in chapters_cache:
            _cm = re.search(r"(\d+)", str(_cid))
            if _cm:
                _ch_nums.append(int(_cm.group(1)))
        _max_ch = max(_ch_nums) if _ch_nums else 0
        if _max_ch > 14 and ASVS_SPEC_VERSION.startswith("4"):
            print(f"  WARN: ASVS_SPEC_VERSION={ASVS_SPEC_VERSION} but the data "
                  f"store holds chapters up to V{_max_ch}; 4.x stops at V14. "
                  f"Re-run asvs_load_data or correct ASVS_SPEC_VERSION.",
                  flush=True)
        elif _max_ch and _max_ch <= 14 and ASVS_SPEC_VERSION.startswith("5"):
            print(f"  WARN: ASVS_SPEC_VERSION={ASVS_SPEC_VERSION} but the data "
                  f"store holds chapters only up to V{_max_ch}; this looks "
                  f"like a 4.x dataset.", flush=True)
        print(f"  ASVS spec version: {ASVS_SPEC_VERSION} "
              f"(chapters loaded up to V{_max_ch or '?'})", flush=True)

        def get_asvs_level(section_id):
            ctx = asvs_context.get(section_id)
            if ctx and ctx.get("level"):
                return f"L{ctx['level']}"
            return "L?"

        # ============================================================
        # PHASE 3: Domain-Grouped Consolidation
        # ============================================================
        print("\n=== PHASE 3: Domain-grouped consolidation ===")

        # Domain groups from input or one project defaults
        if domain_groups_raw:
            DOMAIN_GROUPS = json.loads(domain_groups_raw) if isinstance(domain_groups_raw, str) else domain_groups_raw
            print(f"  Using provided domain groups: {len(DOMAIN_GROUPS)} domains", flush=True)
        else:
            DOMAIN_GROUPS = {
                "input_encoding": ["1.1.1","1.1.2","1.2.1","1.2.2","1.2.3","1.2.4","1.2.5","1.3.1","1.3.2","1.4.1","1.4.2","1.4.3","1.5.1"],
                "business_logic": ["2.1.1","2.2.1","2.2.2","2.3.1","2.4.1"],
                "session_csrf": ["3.2.1","3.2.2","3.3.1","3.4.1","3.4.2","3.5.1","3.5.2","3.5.3","3.7.1","3.7.2"],
                "content_type": ["4.1.1","4.2.1","4.3.1","4.3.2","4.4.1"],
                "file_path": ["5.1.1","5.2.1","5.2.2","5.3.1","5.3.2","5.4.1","5.4.2","5.4.3"],
                "auth_rate_limit": ["6.1.1","6.2.1","6.2.2","6.2.3","6.2.4","6.2.5","6.2.6","6.2.7","6.2.8","6.3.1","6.3.2","6.4.1","6.4.2","6.5.1","6.5.2","6.5.3","6.5.4","6.5.5","6.6.1","6.6.2","6.6.3","6.8.1","6.8.2","6.8.3","6.8.4"],
                "session_token": ["7.1.1","7.1.2","7.1.3","7.2.1","7.2.2","7.2.3","7.2.4","7.3.1","7.3.2","7.4.1","7.4.2","7.5.1","7.5.2","7.6.1","7.6.2"],
                "authorization": ["8.1.1","8.2.1","8.2.2","8.3.1","8.4.1"],
                "jwt_token": ["9.1.1","9.1.2","9.1.3","9.2.1"],
                "oauth": ["10.1.1","10.1.2","10.2.1","10.2.2","10.3.1","10.3.2","10.3.3","10.3.4","10.4.1","10.4.2","10.4.3","10.4.4","10.4.5","10.5.1","10.5.2","10.5.3","10.5.4","10.5.5","10.6.1","10.6.2","10.7.1","10.7.2","10.7.3"],
                "crypto_tls": ["11.1.1","11.1.2","11.2.1","11.2.2","11.2.3","11.3.1","11.3.2","11.4.1","11.5.1","11.6.1","12.1.1","12.2.1","12.2.2","12.3.1","12.3.2","12.3.3","12.3.4"],
                "api_scm_client": ["13.1.1","13.2.1","13.2.2","13.2.3","13.2.4","13.2.5","13.3.1","13.3.2","13.4.1","14.1.1","14.1.2","14.2.1","14.3.1"],
                "dependencies": ["15.1.1","15.2.1","15.3.1"],
                "audit_logging": ["16.1.1","16.2.1","16.2.2","16.2.3","16.2.4","16.2.5","16.3.1","16.3.2","16.3.3","16.3.4","16.4.1","16.4.2","16.4.3","16.5.1","16.5.2","16.5.3"],
                "webrtc": ["17.1.1","17.2.1","17.2.2","17.2.3","17.2.4","17.3.1","17.3.2"],
            }
            print(f"  Using the default domain groups: {len(DOMAIN_GROUPS)} domains", flush=True)

        section_to_domain = {}
        for domain, sections in DOMAIN_GROUPS.items():
            for section in sections:
                section_to_domain[section] = domain

        chapter_domain_map = {}
        for domain, sections in DOMAIN_GROUPS.items():
            for section in sections:
                chapter = ".".join(section.split(".")[:2])
                chapter_domain_map[chapter] = domain

        domain_reports = {domain: {} for domain in DOMAIN_GROUPS}
        domain_reports["misc"] = {}

        for report_key, extracted in all_extracted.items():
            asvs_section = extracted.get("asvs_section", "")
            if not asvs_section:
                filename_part = report_key.split(":")[-1] if ":" in report_key else report_key
                match = re.match(r'(\d+\.\d+\.\d+)', filename_part)
                if match:
                    asvs_section = match.group(1)

            domain = section_to_domain.get(asvs_section)
            if not domain and asvs_section:
                chapter = ".".join(asvs_section.split(".")[:2])
                domain = chapter_domain_map.get(chapter, "misc")
            if not domain:
                domain = "misc"

            if domain not in domain_reports:
                domain_reports[domain] = {}
            domain_reports[domain][report_key] = extracted

        domain_reports = {d: r for d, r in domain_reports.items() if r}

        for domain, rpts in domain_reports.items():
            finding_count = sum(len(r.get("findings", [])) for r in rpts.values())
            print(f"  {domain}: {len(rpts)} reports, {finding_count} findings")

        CONSOLIDATION_PROMPT = f"""You are a security audit consolidator. You are given extracted findings from multiple ASVS audit reports within the SAME security domain.

Audit scope: up to {level}

Your job is to:
1. **Identify TRUE duplicates**: The EXACT same vulnerability in the EXACT same code location. Merge these into ONE finding.
2. **Preserve EVERY unique finding**. If in doubt, keep findings SEPARATE.
3. **Track ASVS levels**: Each finding must list which ASVS level(s) apply based on its ASVS sections.
4. **Use the ASVS requirement descriptions** provided to understand what each section tests for.
5. **Do NOT add cross-references between findings.**
6. **Preserve code verbatim.** Where a source finding's description or remediation contains a fenced code block, carry it through into the consolidated finding UNCHANGED. Never summarise code into prose, and never drop it when merging duplicates -- if two merged findings both carry code, keep the more complete excerpt. A file:line pointer is not a substitute for the code itself.

**Deduplication test**: If a developer could fix one WITHOUT fixing the other, they are SEPARATE findings.

**JSON validity with embedded code**: code blocks live INSIDE JSON string values, so every newline in them must be escaped as \\n and every double quote as \\". The whole response must remain one parseable JSON object.

Return valid JSON:
{{
  "domain": "domain_name",
  "consolidated_findings": [
    {{
      "temp_id": "DOMAIN-N",
      "severity": "Critical|High|Medium|Low|Informational",
      "title": "descriptive title",
      "description": "full description; carry through any vulnerable code excerpt from the source findings verbatim, in a fenced code block",
      "cwe": "CWE-NNN or null",
      "asvs_sections": ["X.Y.Z", ...],
      "asvs_levels": ["L1", "L2"],
      "affected_files": [{{"file": "path", "line": "N"}}],
      "source_reports": ["filename.md", ...],
      "recommended_remediation": "specific fix; include the corrected code verbatim in a fenced code block whenever the fix is code-level",
      "merged_from": ["original finding IDs"]
    }}
  ],
  "positive_controls": [
    {{"control": "description", "evidence": "where observed", "files": ["file:line"]}}
  ],
  "asvs_statuses": {{
    "X.Y.Z": {{"status": "Pass|Fail|Partial|N/A", "title": "section title"}}
  }},
  "dedup_log": [
    "Merged FINDING-X with FINDING-Y because: reason"
  ]
}}"""

        consolidation_semaphore = asyncio.Semaphore(CONSOLIDATION_CONCURRENCY)
        domain_consolidated = {}

        def build_asvs_context_block(rpts):
            domain_asvs_sections = set()
            for rpt_data in rpts.values():
                s = rpt_data.get("asvs_section", "")
                if s:
                    domain_asvs_sections.add(s)
            if not domain_asvs_sections:
                return ""
            ctx_lines = []
            for sid in sorted(domain_asvs_sections):
                ctx = asvs_context.get(sid)
                if ctx:
                    ctx_lines.append(
                        f"- **{sid}** ({get_asvs_level(sid)}, {ctx['section_name']}): "
                        f"{ctx['req_description'][:300]}"
                    )
            if not ctx_lines:
                return ""
            return "\n\n## ASVS Requirement Descriptions\n" + "\n".join(ctx_lines)

        # Same pre-load pattern for the consolidation cache.
        try:
            consolidation_cache_all = consolidation_ns.get_all() or {}
        except Exception as e:
            print(f"  WARN: consolidation cache pre-load failed, falling back to per-key: {e}")
            consolidation_cache_all = None

        def _carry_forward(domain, rpts):
            """A domain's findings as extracted, without a merge call."""
            out = {"domain": domain, "consolidated_findings": [], "positive_controls": [],
                   "asvs_statuses": {}, "dedup_log": []}
            for report_key, extracted in rpts.items():
                for fi, finding in enumerate(extracted.get("findings", []) or []):
                    asvs_sec = finding.get("asvs_section", "") or extracted.get("asvs_section", "")
                    out["consolidated_findings"].append({
                        "temp_id": f"{domain.upper()}-{len(out['consolidated_findings']) + 1}",
                        "severity": finding.get("severity", "Medium"),
                        "title": finding.get("title", "Unknown"),
                        "description": finding.get("description", ""),
                        "cwe": finding.get("cwe"),
                        "asvs_sections": [asvs_sec] if asvs_sec else [],
                        "asvs_levels": [get_asvs_level(asvs_sec)] if asvs_sec else [],
                        "affected_files": finding.get("affected_files", []),
                        "source_reports": [report_key],
                        "recommended_remediation": finding.get("recommended_remediation", ""),
                        "merged_from": [finding.get("finding_id")] if finding.get("finding_id") else [],
                    })
                section = extracted.get("asvs_section", "")
                if section:
                    out["asvs_statuses"][section] = {
                        "status": extracted.get("asvs_status", "Unknown"),
                        "title": extracted.get("asvs_section_title", "")}
                out["positive_controls"].extend(extracted.get("positive_controls", []) or [])
            return out

        async def _consolidate_domain_llm(domain, rpts):
            # Cache key must change when the input findings change. Previously
            # the cache was keyed on just the domain name, which meant any
            # earlier consolidation result was reused regardless of how the
            # input had changed. After re-running audit with new findings,
            # the cache returned the old (stale) consolidation, silently
            # dropping all the new findings.
            #
            # Now the key incorporates a content hash of the input reports
            # so any change in the inputs produces a fresh consolidation.
            import hashlib
            rpts_repr = json.dumps(rpts, sort_keys=True, default=str)
            input_hash = hashlib.sha256(rpts_repr.encode()).hexdigest()[:16]
            # The key also covers HOW the merge is done, not just what goes
            # into it. consolidation:* survives clearCache by design, so with
            # the inputs unchanged a rerun would replay the previous result
            # and a change to the merge strategy or prompt would never take
            # effect -- which is exactly how a 50-report domain would keep
            # returning the 3 findings its two oversized calls produced.
            _merge_fp = hashlib.sha256(
                f"{MERGE_MAX_REPORTS}\x00{MERGE_MAX_FINDINGS}\x00m2\x00{MERGE_MAX_TOKENS}\x00{CONSOLIDATION_PROMPT}"
                .encode("utf-8")).hexdigest()[:8]
            cache_key = f"{domain}:{input_hash}:{_merge_fp}"

            # Pre-loaded dict lookup; see get_all() above.
            if consolidation_cache_all is not None:
                cached = consolidation_cache_all.get(cache_key)
            else:
                cached = consolidation_ns.get(cache_key)
            if cached:
                print(f"  {domain}: cached ({len(cached.get('consolidated_findings', []))} findings)")
                return domain, cached

            # The semaphore gates each model call, not the whole domain: a
            # domain's sub-groups used to run one after another while holding
            # one slot, so the largest domain set the length of the step.
            if True:
                print(f"  {domain}: consolidating {len(rpts)} reports...", flush=True)
                # CONSOLIDATION_PROMPT is identical for every domain and
                # sub-group: cache_prefix, with only the findings in the
                # message. Each group's FULL prompt is size-checked below.
                limit = MEDIUM_PROMPT_LIMIT

                # MERGE IN SMALL GROUPS. A merge call has to restate every
                # finding it keeps, so its cost scales with findings in, not
                # reports in -- and when the answer runs past the output
                # budget it is cut mid-JSON, the regex finds no complete
                # object, and the whole sub-group is dropped silently.
                #
                # Halving once was not enough. On 2026-10-03,
                # cryptography_and_secrets took 50 reports carrying 30
                # findings into two 25-report calls and came back with 3;
                # logging took 25 reports / 25 findings and returned 2. The
                # run reported 84 findings from 126 extracted, and 13
                # requirements were left marked Fail or Partial with no
                # finding behind them. (The run before, at a lower budget,
                # lost a whole domain the same way.)
                #
                # So: chunk into groups of at most
                # ASVS_CONSOLIDATE_MERGE_MAX_REPORTS (10), and halve any group
                # that still does not fit the context window, until each call
                # is small enough that its answer fits. Groups that come back
                # empty are counted and reported rather than vanishing.
                # ...and at most ASVS_CONSOLIDATE_MERGE_MAX_FINDINGS (12) findings.
                # Reports per call was not enough: on vllm (2026-12-08)
                # input_validation_and_parsing sent 6 reports carrying 39
                # findings in one call; gemma4-26b wrote 80k chars and was cut
                # off, the repaired JSON held no findings, and all 39 were lost
                # -- 61 extracted became 15. A report with more findings than
                # the cap is split into parts.
                #
                # And a merge that fails -- no JSON, an answer cut off before
                # it closed, or no findings back from findings in -- is retried
                # with thinking off, and if it still fails its findings go
                # forward as extracted. The cross-domain step dedups them.
                # Nothing is dropped and nothing broken is cached.
                if True:
                    items = []
                    for _rk, _rv in rpts.items():
                        _fs = list(_rv.get("findings") or [])
                        if len(_fs) > MERGE_MAX_FINDINGS:
                            for _pi in range(0, len(_fs), MERGE_MAX_FINDINGS):
                                items.append((f"{_rk}#part{_pi // MERGE_MAX_FINDINGS + 1}",
                                              {**_rv, "findings": _fs[_pi:_pi + MERGE_MAX_FINDINGS]}))
                        else:
                            items.append((_rk, _rv))

                    def _n_findings(g):
                        return sum(len(v.get("findings") or []) for v in g.values())

                    def _group_fits(g):
                        if _n_findings(g) > MERGE_MAX_FINDINGS:
                            return False
                        g_msg = (f"Domain: {domain}{build_asvs_context_block(g)}\n\nFindings:"
                                 f"\n\n{json.dumps(g, indent=2, default=str)}")
                        return est_msg_tokens(
                            [{"role": "user", "content": f"{CONSOLIDATION_PROMPT}\n\n{g_msg}"}],
                            MEDIUM["provider"], MEDIUM["model"]) <= limit

                    queue = [dict(items[i:i + MERGE_MAX_REPORTS])
                             for i in range(0, len(items), MERGE_MAX_REPORTS)]
                    groups = []
                    while queue:
                        g = queue.pop(0)
                        if len(g) > 1 and not _group_fits(g):
                            gi = list(g.items())
                            half = len(gi) // 2
                            queue[0:0] = [dict(gi[:half]), dict(gi[half:])]
                        else:
                            groups.append(g)

                    if len(groups) > 1:
                        print(f"    {domain}: {len(rpts)} reports, {_n_findings(rpts)} findings "
                              f"-> {len(groups)} merge call(s)", flush=True)

                    def _answer_closed(text):
                        t = (text or "").strip()
                        while t.endswith("`"):
                            t = t.rstrip("`").strip()
                        return t.endswith("}")

                    async def _merge_group(si, sub):
                        """One sub-group's merge: (parsed JSON, ok)."""
                        sub_data = json.dumps(sub, indent=2, default=str)
                        sub_asvs = build_asvs_context_block(sub)
                        sub_msg = (f"Domain: {domain} (sub-group {si+1}/{len(groups)})"
                                   f"{sub_asvs}\n\nFindings:\n\n{sub_data}")
                        sub_messages = [{"role": "user", "content": sub_msg}]
                        _n_in = _n_findings(sub)
                        # Retry a failed sub-group. On 2026-10-04 six merge
                        # calls produced nothing and every one was the gateway
                        # answering "Unauthorized" mid-restart: transient. The
                        # retry also drops thinking, which is what usually ran
                        # the answer past max_tokens.
                        _params = dict(_merge["params"])
                        _why = "no attempt"
                        for attempt in range(1, MERGE_ATTEMPTS + 1):
                            result, err = None, None
                            try:
                                async with consolidation_semaphore:
                                    result, _ = await call_llm(
                                        provider=MEDIUM["provider"], model=MEDIUM["model"],
                                        messages=sub_messages,
                                        parameters=_params, timeout=_merge["timeout"],
                                        cache_prefix=CONSOLIDATION_PROMPT, **_stream_kw(_merge))
                            except Exception as e:
                                err = e
                            parsed = None
                            if err is not None:
                                _why = f"{type(err).__name__}: {err}"
                            elif not result or not re.search(r'\{[\s\S]*\}', result):
                                _why = f"no JSON in answer ({len(result or '')} chars)"
                            elif not _answer_closed(result):
                                _why = f"answer cut off before the JSON closed ({len(result):,} chars)"
                            else:
                                parsed = parse_llm_json(re.search(r'\{[\s\S]*\}', result).group())
                                if not isinstance(parsed, dict):
                                    _why, parsed = "unparseable JSON", None
                                elif _n_in and not (parsed.get("consolidated_findings") or []):
                                    _why, parsed = f"no findings back from {_n_in} in", None
                            if parsed is not None:
                                return parsed, True
                            if attempt < MERGE_ATTEMPTS:
                                _params.pop("reasoning_effort", None)
                                print(f"    {domain} sub-group {si+1}/{len(groups)} attempt "
                                      f"{attempt} failed ({_why}); retrying in 10s with "
                                      f"thinking off", flush=True)
                                await asyncio.sleep(10)
                        print(f"    WARNING {domain} sub-group {si+1}/{len(groups)} failed "
                              f"after {MERGE_ATTEMPTS} attempt(s) ({_why}); its {_n_in} "
                              f"finding(s) go forward unmerged", flush=True)
                        return _carry_forward(domain, sub), False

                    _outs = await asyncio.gather(*[_merge_group(si, sub)
                                                   for si, sub in enumerate(groups)])
                    _failed = sum(1 for _o, _ok in _outs if not _ok)
                    merged = {"domain": domain, "consolidated_findings": [], "positive_controls": [], "asvs_statuses": {}, "dedup_log": []}
                    for sr, _ok in _outs:
                        merged["consolidated_findings"].extend(sr.get("consolidated_findings", []) or [])
                        merged["positive_controls"].extend(sr.get("positive_controls", []) or [])
                        merged["asvs_statuses"].update(sr.get("asvs_statuses", {}) or {})
                        merged["dedup_log"].extend(sr.get("dedup_log", []) or [])
                    # Groups number their findings independently; the
                    # cross-domain step refers to them by temp_id.
                    _ids = set()
                    for _n, _f in enumerate(merged["consolidated_findings"], 1):
                        if isinstance(_f, dict):
                            if not _f.get("temp_id") or _f["temp_id"] in _ids:
                                _f["temp_id"] = f"{domain.upper()}-M{_n}"
                            _ids.add(_f["temp_id"])
                    # Report parts back to their report.
                    for _f in merged["consolidated_findings"]:
                        if isinstance(_f, dict) and isinstance(_f.get("source_reports"), list):
                            _seen_sr = []
                            for _sr in _f["source_reports"]:
                                _sr = re.sub(r"#part\d+$", "", str(_sr))
                                if _sr not in _seen_sr:
                                    _seen_sr.append(_sr)
                            _f["source_reports"] = _seen_sr
                    print(f"    Result: {len(merged['consolidated_findings'])} findings "
                          f"from {_n_findings(rpts)} in, {len(groups)} merge call(s)"
                          + (f", {_failed} carried forward unmerged" if _failed else ""),
                          flush=True)
                    if not _failed:
                        consolidation_ns.set(cache_key, merged)
                    return domain, merged

        # ASVS_CONSOLIDATE_DOMAIN_MERGE: "llm" (default) merges each domain's
        # findings with the model; "code" (opt-in) carries them forward as
        # extracted and leaves deduplication to the cross-domain step.
        _DOMAIN_MERGE = (os.environ.get("ASVS_CONSOLIDATE_DOMAIN_MERGE") or "llm").strip().lower()

        async def consolidate_domain(domain, rpts):
            """Merge a domain: the model sees only reports with findings.

            Reports without findings carry a verdict and positive controls and
            nothing to merge, yet they went to the model with the rest, nine to
            a call at up to 32,000 output tokens: on one run
            one domain took 7 merge calls for 10 findings
            across 62 reports. Their verdicts and controls are now taken as
            extracted, which is what the fallback below already does when a
            merge fails. ASVS_SKIP_EMPTY_REPORTS=false sends them all again.
            """
            if _DOMAIN_MERGE == "code":
                # No merge call at all: each extracted finding goes forward
                # as it is, exactly as the fallback below does when a merge
                # fails, and the cross-domain step (3.5) -- which groups every
                # finding, from any domain, by shared file, CWE or symbol and
                # has the model judge each group -- does the deduplication.
                out = _carry_forward(domain, rpts)
                print(f"  {domain}: {len(out['consolidated_findings'])} finding(s) carried "
                      f"forward without a merge call (ASVS_CONSOLIDATE_DOMAIN_MERGE=code)", flush=True)
                return domain, out
            if not _SKIP_EMPTY:
                return await _consolidate_domain_llm(domain, rpts)
            _with = {k: v for k, v in rpts.items() if v.get("findings")}
            _without = {k: v for k, v in rpts.items() if not v.get("findings")}
            code_part = {"domain": domain, "consolidated_findings": [], "positive_controls": [],
                         "asvs_statuses": {}, "dedup_log": []}
            for _rk, _ex in _without.items():
                _sec = _ex.get("asvs_section", "")
                if _sec:
                    code_part["asvs_statuses"][_sec] = {
                        "status": _ex.get("asvs_status", "Unknown"),
                        "title": _ex.get("asvs_section_title", "")}
                code_part["positive_controls"].extend(_ex.get("positive_controls", []) or [])
            if not _with:
                print(f"  {domain}: {len(rpts)} report(s), none with findings: "
                      f"verdicts taken as extracted, no merge call", flush=True)
                return domain, code_part
            if _without:
                print(f"  {domain}: merging {len(_with)} report(s) with findings; "
                      f"{len(_without)} without findings keep their extracted verdicts",
                      flush=True)
            _d, merged = await _consolidate_domain_llm(domain, _with)
            if not merged:
                return domain, None      # the caller's fallback covers every report
            merged = dict(merged)
            merged["asvs_statuses"] = {**code_part["asvs_statuses"],
                                       **(merged.get("asvs_statuses") or {})}
            merged["positive_controls"] = list(merged.get("positive_controls") or []) \
                + code_part["positive_controls"]
            return domain, merged

        consolidation_results = await asyncio.gather(*[
            consolidate_domain(domain, rpts) for domain, rpts in domain_reports.items()
        ])

        for domain, consolidated in consolidation_results:
            if consolidated:
                domain_consolidated[domain] = consolidated
            else:
                domain_consolidated[domain] = _carry_forward(domain, domain_reports[domain])

        total_consolidated = sum(len(d.get("consolidated_findings", [])) for d in domain_consolidated.values())
        print(f"\nTotal consolidated findings (pre-cross-domain): {total_consolidated}")

        # ============================================================
        # PHASE 3.5: Cross-Domain Deduplication
        # ============================================================
        print("\n=== PHASE 3.5: Cross-domain deduplication ===")

        xd_all = []
        for domain, data in domain_consolidated.items():
            for fi, finding in enumerate(data.get("consolidated_findings", [])):
                finding["_xd_domain"] = domain
                finding["_xd_idx"] = fi
                xd_all.append(finding)

        # GROUP ON EVERY FILE A FINDING NAMES, AND ON ITS CWE.
        #
        # This used to key on affected_files[0] alone. Two findings about one
        # root cause rarely list their files in the same order -- one names the
        # interface, the other the implementation; one leads with the caller,
        # the other with the callee -- so they landed in different groups and
        # were never compared. On the Rust run a reviewer found five sets of
        # duplicates that the dedup had never had the chance to look at:
        # Etcd CA/TLS configuration, Java credential exposure via a generated
        # toString(), temporary-file suffix generation, compose validation, and
        # a trio around one executor parameter.
        #
        # CWE is the second key. Two findings that share a weakness class and
        # any one file are candidates even when their titles have nothing in
        # common, which is the case the title clustering below cannot reach.
        _SEV_RANK = {"critical": 4, "high": 3, "medium": 2,
                     "low": 1, "informational": 0, "info": 0}

        def affected_paths(finding):
            # One spelling per file: "./app/x.py", "/app/x.py" and
            # "app/x.py#L12" are the same file, and used to be three keys.
            out = []
            for x in finding.get("affected_files", []) or []:
                p = (x.get("file") or "") if isinstance(x, dict) else str(x)
                p = str(p).split(":")[0].split(" (")[0].split("#")[0].strip().strip("`").strip()
                while p.startswith("./"):
                    p = p[2:]
                p = p.lstrip("/")
                if p and p not in out:
                    out.append(p)
            return out

        def finding_cwe(finding):
            m = re.search(r"CWE[-\s]?(\d+)", str(finding.get("cwe") or ""), re.I)
            return f"CWE-{m.group(1)}" if m else ""

        def norm_title(t):
            # A model can return "title": null; .get(k, "") gives None then.
            t = (t or "").lower().strip()
            for noise in ["completely ", "critical: ", "high: ", "medium: ", "low: "]:
                t = t.replace(noise, "")
            t = re.sub(r'[^a-z0-9 ]', '', t)
            t = re.sub(r'\s+', ' ', t).strip()
            return t

        # The code a title names: snake_case names, dotted names and calls,
        # e.g. "mfa_enabled is a no-op" or "print() in the LDAP path". Two
        # findings about one flag or one call are candidates even when they
        # name different files (one the model, one the route that reads it).
        _SYM = re.compile(r"`([^`]{3,60})`|\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)(\(\))?")

        def title_symbols(t):
            out = set()
            for m in _SYM.finditer(t or ""):
                if m.group(1):
                    s_ = m.group(1).strip().rstrip("()")
                elif m.group(3) or "_" in m.group(2).strip("_") or "." in m.group(2):
                    s_ = m.group(2)
                else:
                    continue
                s_ = s_.strip().lower()
                if len(s_) >= 4 and re.search(r"[a-z]", s_):
                    out.add(s_)
            return out

        def dedup_keys(finding):
            keys = set(f"file:{p}" for p in affected_paths(finding))
            c = finding_cwe(finding)
            if c:
                keys.add(f"cwe:{c}")
            keys |= {f"sym:{x}" for x in title_symbols(finding.get("title"))}
            return keys

        # TITLES TOO. Run 2026-12-04 (vllm) reported "Internal infrastructure
        # parameters returned without opt-in gating" and "... exposed in API
        # responses" as separate findings: different files, no CWE, no code
        # name in the title, so no shared key and never compared. The patch
        # step's duplicate check (asvs_compare_open_issues_prs) compares by
        # meaning and caught 35 such pairs on that run. Findings whose titles
        # share most of their significant words are candidates now.
        _STOP = {"with", "without", "from", "that", "this", "into", "before", "after",
                 "missing", "lack", "lacks", "explicit", "potential", "possible",
                 "user", "supplied", "field", "fields", "value", "values"}

        def _title_words(t):
            return {w for w in re.findall(r"[a-z0-9_]+", (t or "").lower())
                    if len(w) >= 4 and w not in _STOP}

        _tw = [(_f, _title_words(_f.get("title"))) for _f in xd_all]
        _parent = list(range(len(_tw)))

        def _root(i):
            while _parent[i] != i:
                _parent[i] = _parent[_parent[i]]
                i = _parent[i]
            return i
        for _i in range(len(_tw)):
            for _j in range(_i + 1, len(_tw)):
                _a, _b = _tw[_i][1], _tw[_j][1]
                if len(_a) >= 2 and len(_b) >= 2 and len(_a & _b) / len(_a | _b) >= 0.34:
                    _parent[_root(_j)] = _root(_i)
        _title_key = {id(_tw[_i][0]): f"title:{_root(_i)}" for _i in range(len(_tw))}

        _by_key = {}
        for finding in xd_all:
            _keys = dedup_keys(finding) | {_title_key[id(finding)]}
            for _k in _keys:
                _by_key.setdefault(_k, []).append(finding)
        file_groups = {k: g for k, g in _by_key.items() if len(g) >= 2}
        print(f"  dedup candidates: {len(file_groups)} group(s) sharing a file, "
              f"a CWE or a named symbol, over {len(xd_all)} finding(s)", flush=True)

        xd_merge_count = 0
        xd_removed = set()

        def merge_into(primary, duplicate):
            for sr in duplicate.get("source_reports", []):
                if sr not in primary.get("source_reports", []):
                    primary.setdefault("source_reports", []).append(sr)
            for sec in duplicate.get("asvs_sections", []):
                if sec not in primary.get("asvs_sections", []):
                    primary.setdefault("asvs_sections", []).append(sec)
            for lv in duplicate.get("asvs_levels", []):
                if lv not in primary.get("asvs_levels", []):
                    primary.setdefault("asvs_levels", []).append(lv)
            primary.setdefault("merged_from", []).append(duplicate.get("temp_id", "unknown"))
            # RECONCILE SEVERITY. merge_into unioned the requirement ids and
            # the source reports and left severity alone, so the surviving
            # finding kept whichever severity its own pass happened to assign.
            # A reviewer found the same Java toString() exposure carrying two
            # different severities across its duplicates, which is the clearest
            # possible sign that neither number was derived from anything.
            # Take the higher, and keep the disagreement: two passes that
            # scored one root cause differently is a fact about confidence, not
            # noise to discard.
            _ps = str(primary.get("severity") or "").strip()
            _ds = str(duplicate.get("severity") or "").strip()
            if _SEV_RANK.get(_ds.lower(), -1) > _SEV_RANK.get(_ps.lower(), -1):
                primary["severity"] = _ds
            if _ps and _ds and _ps.lower() != _ds.lower():
                primary.setdefault("severity_disagreement", []).append(
                    f"{duplicate.get('temp_id', '?')}:{_ds}")
            # The longer text wins only between findings about the same file.
            # Across files it left one finding's title and file over the
            # other's code and explanation (rai-governor, 2026-12-22), and the
            # patch step then disputed it for citing code the file lacks.
            _pf, _df = affected_paths(primary), affected_paths(duplicate)
            _same = not _pf or not _df or _pf[0] == _df[0]
            for _k in ("description", "recommended_remediation"):
                if duplicate.get(_k) and (not primary.get(_k) or (
                        _same and len(duplicate[_k]) > len(primary[_k]))):
                    primary[_k] = duplicate[_k]
            if not _same:
                primary["description"] = (str(primary.get("description") or "").rstrip()
                    + f"\n\n**Also in:** `{_df[0]}`: {str(duplicate.get('title') or '').strip()}")
            for _x in duplicate.get("affected_files", []) or []:
                _xp = affected_paths({"affected_files": [_x]})
                if _xp and _xp[0] not in _pf:
                    primary.setdefault("affected_files", []).append(_x)
                    _pf.append(_xp[0])

        for pf, group in file_groups.items():
            if len(group) < 2:
                continue
            title_clusters = {}
            for finding in group:
                nt = norm_title(finding.get("title", ""))
                title_clusters.setdefault(nt, []).append(finding)
            for nt, cluster in title_clusters.items():
                if len(cluster) < 2:
                    continue
                cluster.sort(key=lambda f: len(f.get("source_reports", [])), reverse=True)
                primary = cluster[0]
                for duplicate in cluster[1:]:
                    dup_key = (duplicate["_xd_domain"], duplicate["_xd_idx"])
                    if dup_key in xd_removed:
                        continue
                    merge_into(primary, duplicate)
                    xd_removed.add(dup_key)
                    xd_merge_count += 1

        # LLM-assisted dedup for large file groups
        # PAIRS GO TO THE MODEL TOO. This required len(g) >= 3, so a pair of
        # duplicates was structurally excluded from ever being compared --
        # and four of the five duplicate sets a reviewer found on the Rust
        # run were pairs. The deterministic clustering above only catches
        # near-identical titles, which is not how two passes describe one bug.
        #
        # A group is skipped when the same set of findings has already been
        # sent under another key, so a pair sharing both a file and a CWE
        # costs one call rather than two.
        _seen_sigs = set()
        xd_llm_groups = {}
        for _k, _group in file_groups.items():
            _survivors = [f for f in _group
                          if (f["_xd_domain"], f["_xd_idx"]) not in xd_removed]
            if len(_survivors) < 2:
                continue
            _sig = frozenset((f["_xd_domain"], f["_xd_idx"]) for f in _survivors)
            if _sig in _seen_sigs:
                continue
            _seen_sigs.add(_sig)
            xd_llm_groups[_k] = _survivors

        if xd_llm_groups:
            XD_DEDUP_PROMPT = """You are deduplicating security findings that share a file, a weakness class or a subject, possibly from different ASVS requirements or domain groups.

Two findings are TRUE DUPLICATES if they describe the same weakness, so that one fix resolves both. That includes: one defect reported under different ASVS requirements (the requirement mappings are kept on the surviving finding, so merging loses no compliance coverage); one defect described at its source and at its symptom; and one pattern reported per handler or per file when the fix is a single shared change (one validator, one middleware, one default). Two separate defects that happen to sit in one file, or that need separate fixes, are NOT duplicates.

Return JSON: {"merges": [{"keep": "TEMP-ID", "absorb": ["TEMP-ID-1"], "reason": "same bug"}]}
If no duplicates: {"merges": []}"""

            # A failed call used to be swallowed (except: pass), and a group
            # too big for the context was skipped, both silently: the pairs
            # in it were never judged and nothing said so. Now a group too
            # big is judged in overlapping chunks, a call that fails or
            # returns no JSON is retried once without reasoning (thinking can
            # use the whole output budget), and the counts are printed.
            _xd_calls = _xd_failed = 0

            def _xd_chunks(group):
                if len(group) <= 12:
                    return [group]
                step = 8
                return [group[i:i + 12] for i in range(0, len(group) - 4, step)]

            async def _xd_ask(messages):
                p2 = dict(MEDIUM["params"])
                for attempt in (1, 2):
                    try:
                        result, _ = await call_llm(provider=MEDIUM["provider"],
                            model=MEDIUM["model"], messages=messages,
                            parameters=p2, timeout=UTILITY_TIMEOUT, **_stream_kw(MEDIUM))
                        json_match = re.search(r'\{[\s\S]*\}', result or "")
                        parsed = parse_llm_json(json_match.group()) if json_match else None
                        if isinstance(parsed, dict):
                            return parsed
                        err = "no JSON object in the answer"
                    except Exception as e:
                        err = f"{type(e).__name__}: {e}"
                    if attempt == 1:
                        p2.pop("reasoning_effort", None)
                return {"_error": err}

            _xd_work = [(pf, chunk) for pf, whole_group in xd_llm_groups.items()
                        for chunk in _xd_chunks(whole_group)]
            for pf, group in _xd_work:
                group = [f for f in group if (f["_xd_domain"], f["_xd_idx"]) not in xd_removed]
                if len(group) < 2:
                    continue
                group_data = [{"temp_id": f"{f['_xd_domain']}:{f.get('temp_id','?')}", "title": f.get("title") or "", "description": (f.get("description") or "")[:500], "asvs_sections": f.get("asvs_sections") or [], "affected_files": (f.get("affected_files") or [])[:3]} for f in group]
                if pf.startswith("file:"):
                    _shared = "file " + pf.split("file:", 1)[1]
                elif pf.startswith("cwe:"):
                    _shared = "weakness class " + pf.split("cwe:", 1)[1]
                elif pf.startswith("title:"):
                    _shared = "a similar subject (their titles overlap)"
                else:
                    _shared = "the code name " + pf.split("sym:", 1)[1]
                messages = [{"role": "user", "content": f"{XD_DEDUP_PROMPT}\n\nThese findings share: {_shared}\n\n{json.dumps(group_data, indent=2, default=str)}"}]
                if est_msg_tokens(messages, MEDIUM["provider"], MEDIUM["model"]) > min(int(MEDIUM_CONTEXT_WINDOW * 0.60), MEDIUM_PROMPT_LIMIT):
                    _xd_failed += 1
                    print(f"  WARN: dedup group {pf} ({len(group)} findings) is too large "
                          f"to judge; not compared", flush=True)
                    continue
                _xd_calls += 1
                dedup_result = await _xd_ask(messages)
                if "_error" in dedup_result:
                    _xd_failed += 1
                    print(f"  WARN: dedup call for {pf} failed twice "
                          f"({dedup_result['_error']}); {len(group)} findings not compared",
                          flush=True)
                    continue
                lookup = {f"{f['_xd_domain']}:{f.get('temp_id','?')}": f for f in group}
                for merge in dedup_result.get("merges", []) or []:
                    keep = lookup.get(merge.get("keep", ""))
                    if not keep or (keep["_xd_domain"], keep["_xd_idx"]) in xd_removed:
                        continue
                    for abs_key in merge.get("absorb", []) or []:
                        abs_f = lookup.get(abs_key)
                        if abs_f is keep:
                            continue
                        if abs_f and (abs_f["_xd_domain"], abs_f["_xd_idx"]) not in xd_removed:
                            merge_into(keep, abs_f)
                            xd_removed.add((abs_f["_xd_domain"], abs_f["_xd_idx"]))
                            xd_merge_count += 1
            print(f"  dedup model calls: {_xd_calls}, {_xd_failed} group(s) not judged",
                  flush=True)

        if xd_removed:
            for domain, data in domain_consolidated.items():
                data["consolidated_findings"] = [f for fi, f in enumerate(data.get("consolidated_findings", [])) if (domain, fi) not in xd_removed]
            for domain, data in domain_consolidated.items():
                for f in data.get("consolidated_findings", []):
                    f.pop("_xd_domain", None)
                    f.pop("_xd_idx", None)

        # NO EMPTY REQUIREMENT IDS. A finding extracted with a null section,
        # or merged from one, carried None in asvs_sections or asvs_levels,
        # and every ", ".join over them from here on raised TypeError (the
        # executive summary first, after 85 minutes of consolidation). Drop
        # the empty ones and keep the rest as strings.
        for d in domain_consolidated.values():
            for f in d.get("consolidated_findings", []):
                for _k in ("asvs_sections", "asvs_levels"):
                    if _k in f:
                        f[_k] = [str(x) for x in (f.get(_k) or []) if x not in (None, "")]

        total_after_xd = sum(len(d.get("consolidated_findings", [])) for d in domain_consolidated.values())
        # TWO NUMBERS, NOT ONE. A reviewer called the headline count
        # misleading, and it was: several findings were one defect reached from
        # several requirements, counted as several defects. After merging, a
        # finding is a root cause and its asvs_sections are the requirements it
        # breaks, so both are worth saying -- the first is how much work there
        # is, the second is how much of the standard it touches.
        _mappings = sum(len(f.get("asvs_sections") or [])
                        for d in domain_consolidated.values()
                        for f in d.get("consolidated_findings", []))
        print(f"Cross-domain dedup: {xd_merge_count} merges, {total_consolidated} → "
              f"{total_after_xd} findings ({_mappings} requirement mapping(s) "
              f"retained across them)")
        _disagreed = [f.get("global_id") or f.get("temp_id") or "?"
                      for d in domain_consolidated.values()
                      for f in d.get("consolidated_findings", [])
                      if f.get("severity_disagreement")]
        if _disagreed:
            print(f"  severity disagreed within {len(_disagreed)} merged "
                  f"finding(s); kept the highest: {', '.join(_disagreed[:8])}"
                  + (" ..." if len(_disagreed) > 8 else ""))

        # ============================================================
        # PHASE 4: Final Merge and Report Generation
        # ============================================================
        print("\n=== PHASE 4: Final merge and report generation ===")

        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
        all_findings = []

        for domain, data in domain_consolidated.items():
            for finding in data.get("consolidated_findings", []):
                finding["_domain"] = domain
                _cap_sev(finding)
                if "asvs_levels" not in finding or not finding["asvs_levels"]:
                    levels = set()
                    for sec in finding.get("asvs_sections", []):
                        levels.add(get_asvs_level(sec))
                    finding["asvs_levels"] = sorted(levels) if levels else [level]
                all_findings.append(finding)

        # A FENCE CANNOT LIVE INSIDE A SENTENCE.
        #
        # The extraction prompt asks for a quoted code excerpt "VERBATIM inside
        # a fenced code block", and the model obliges mid-sentence:
        #
        #     The expression ```rust
        #     1u64 << val
        #     ``` is evaluated for all register values where val >= 32.
        #
        # Neither of those fences is what the model meant. An opener must be
        # the first thing on its line, so the first is read as an inline code
        # span; a closer must be alone on its line, so the third -- with prose
        # after it -- is read as a NEW opener with that prose as its info
        # string. On run 7a695d9 the result was two code blocks swallowing
        # 42 lines of the report, including the whole of FINDING-002: its
        # heading, its table and its description rendered as source code and
        # no reader would have known the finding was there.
        #
        # Repaired HERE, on the structured field, not on the assembled report.
        # That distinction is the whole reason this is safe: patch-era repair
        # of the finished document was tried and rejected because inserting or
        # deleting a fence changes parity for every block downstream, and on
        # one report both strategies turned 7 damaged spots into more than 160.
        # A single description string has known ends. Moving a fence inside it
        # cannot reach past them.
        #
        # Two rules, both of which only ever ADD a newline:
        #   1. text before a fence  -> break the line so the fence opens its own
        #   2. prose after a fence  -> break the line so the fence closes alone
        # Nothing is deleted, no fence is invented, and well-formed text is
        # returned unchanged.
        def _normalize_fences(text):
            if not text or "```" not in str(text):
                return text
            out = []
            for line in str(text).split("\n"):
                s = line.lstrip()
                indent = line[:len(line) - len(s)]
                i = s.find("```")
                if i < 0:
                    out.append(line)
                    continue
                if i > 0:
                    # Rule 1: a fence that is not the first thing on its line.
                    before = s[:i].rstrip()
                    if before:
                        out.append(indent + before)
                    s = s[i:]
                # s now starts with the fence. Everything after the backtick
                # run is an info string on an opener, which is legal -- but a
                # closer may carry nothing. We cannot know which this is from
                # one line, so the test is whether the tail looks like prose: a
                # language token is one word, no spaces.
                _run = len(s) - len(s.lstrip("`"))
                tail = s[_run:].strip()
                if tail and (" " in tail or len(tail) > 24):
                    # Rule 2: prose after the fence -- the fence closes here
                    # and the prose is the next paragraph.
                    out.append(indent + s[:_run])
                    out.append(tail)
                else:
                    out.append(indent + s)
            return "\n".join(out)

        _fixed_fields = 0
        for _f in all_findings:
            for _k in ("description", "recommended_remediation"):
                _v = _f.get(_k)
                if isinstance(_v, str) and "```" in _v:
                    _n = _normalize_fences(_v)
                    if _n != _v:
                        _f[_k] = _n
                        _fixed_fields += 1
        if _fixed_fields:
            print(f"  normalised {_fixed_fields} field(s) whose code fence was "
                  f"written inside a sentence", flush=True)

        all_findings.sort(key=lambda f: severity_order.get(f.get("severity", "Informational"), 4))

        for i, finding in enumerate(all_findings, 1):
            finding["global_id"] = f"FINDING-{i:03d}"

        # ---- Severity calibration check -----------------------------------
        # Catch the failure mode where the same vulnerability class in the
        # same code area is rated inconsistently (e.g. one CWE-89 finding in
        # groovy-sql at Critical sitting next to two CWE-89 findings in the
        # same subproject at Medium). This does NOT auto-change severities --
        # divergence is sometimes legitimate (different exploitability) -- it
        # surfaces the groups for human review so an inflated/deflated label
        # gets a second look. Deterministic: pure grouping + comparison, no
        # model judgment. Groups by (CWE, top-level code area) where area is
        # the first 3 path segments of the primary affected file, which keeps
        # e.g. subprojects/groovy-sql together without lumping all of src.
        severity_calibration_flags = []
        try:
            def _area_of(finding):
                af = finding.get("affected_files") or []
                if not af:
                    return ""
                first = af[0]
                path = first.get("file", "") if isinstance(first, dict) else str(first)
                return "/".join(path.split("/")[:3])

            groups = {}
            for f in all_findings:
                cwe = (f.get("cwe") or "").strip()
                area = _area_of(f)
                if not cwe or not area:
                    continue
                groups.setdefault((cwe, area), []).append(f)

            for (cwe, area), members in groups.items():
                sevs = {m.get("severity", "Medium") for m in members}
                if len(members) >= 2 and len(sevs) >= 2:
                    ranked = sorted(
                        members,
                        key=lambda m: severity_order.get(m.get("severity", "Informational"), 4))
                    severity_calibration_flags.append({
                        "cwe": cwe,
                        "area": area,
                        "severities": sorted(sevs, key=lambda s: severity_order.get(s, 4)),
                        "findings": [
                            {"id": m["global_id"],
                             "severity": m.get("severity", "Medium"),
                             "title": m.get("title", "")}
                            for m in ranked
                        ],
                    })
            if severity_calibration_flags:
                print(f"  Severity calibration: {len(severity_calibration_flags)} "
                      f"CWE/area group(s) with divergent severities flagged for review",
                      flush=True)
        except Exception as _sc_e:
            print(f"  WARN: severity calibration check failed "
                  f"({type(_sc_e).__name__}: {_sc_e}); continuing", flush=True)

        # Persist the structured findings list so downstream agents (e.g.
        # asvs_compare_open_issues_prs) can read clean JSON instead of
        # re-parsing the rendered consolidated.md. This is the same data we
        # already hold in memory — global_id, title, severity, cwe,
        # affected_files (with line numbers), asvs_sections — written once to
        # a sibling namespace keyed off the same reports namespace the caller
        # passed. Additive: does not change report rendering. Best-effort so a
        # storage hiccup never aborts consolidation.
        if reports_namespace_arg:
            try:
                findings_ns = data_store.use_namespace(
                    f"consolidated_findings:{reports_namespace_arg}")
                # One key holding the whole list; small relative to the report
                # and read in a single get by the compare agent.
                findings_ns.set("findings", json.dumps(all_findings, default=str))
                print(f"  Persisted {len(all_findings)} structured finding(s) "
                      f"to consolidated_findings:{reports_namespace_arg}",
                      flush=True)
            except Exception as _pf_e:
                print(f"  WARN: could not persist structured findings "
                      f"({type(_pf_e).__name__}: {_pf_e}); compare agent will "
                      f"fall back to markdown parsing", flush=True)

        # Cross-references
        print("Building cross-references...")

        def extract_primary_file(finding):
            af = finding.get("affected_files", [])
            if not af:
                return ""
            first = af[0]
            raw = first.get("file", "") if isinstance(first, dict) else str(first)
            return re.sub(r'[:\s(].*', '', raw).strip().strip("`")

        def extract_function_names(finding):
            names = set()
            for af in finding.get("affected_files", []):
                raw = af.get("file", "") if isinstance(af, dict) else str(af)
                for m in re.finditer(r'(?:^|[:\s])([a-zA-Z_]\w*(?:\.\w+)*)\s*\(', raw):
                    names.add(m.group(1))
            return names

        by_file, by_cwe, by_func = {}, {}, {}
        for finding in all_findings:
            gid = finding["global_id"]
            pf = extract_primary_file(finding)
            if pf:
                by_file.setdefault(pf, set()).add(gid)
            cwe = finding.get("cwe", "")
            if cwe and cwe != "null":
                by_cwe.setdefault(cwe, set()).add(gid)
            for fn in extract_function_names(finding):
                by_func.setdefault(fn, set()).add(gid)

        for finding in all_findings:
            gid = finding["global_id"]
            related = set()
            cwe = finding.get("cwe", "")
            if cwe == "null":
                cwe = ""
            if cwe and cwe in by_cwe:
                related |= by_cwe[cwe]
            for fn in extract_function_names(finding):
                if fn in by_func:
                    related |= by_func[fn]
            pf = extract_primary_file(finding)
            if pf and pf in by_file:
                for oid in by_file[pf]:
                    if oid == gid:
                        continue
                    other = next((f for f in all_findings if f["global_id"] == oid), None)
                    if not other:
                        continue
                    ocwe = other.get("cwe", "")
                    if ocwe == "null":
                        ocwe = ""
                    if (cwe and ocwe and cwe == ocwe) or (extract_function_names(finding) & extract_function_names(other)):
                        related.add(oid)
            related.discard(gid)
            finding["related_findings"] = sorted(related)[:10] if related else []

        all_asvs_statuses = {}
        for domain, data in domain_consolidated.items():
            for section, info in data.get("asvs_statuses", {}).items():
                all_asvs_statuses[section] = info
        for rk, extracted in all_extracted.items():
            section = extracted.get("asvs_section", "")
            if section and section not in all_asvs_statuses:
                all_asvs_statuses[section] = {
                    "status": extracted.get("asvs_status", "Unknown"),
                    "title": extracted.get("asvs_section_title", ""),
                }

        # EVERY AUDITED SECTION GETS A ROW. A section was absent from the
        # compliance table whenever nothing assigned it a status: on the
        # 2026-11-07 webapp run, 15.3.3 (extraction failed) and 2.2.3
        # (its bundle never headed it) had no row at all, and nothing said
        # so. Those now read "Not determined" with the reason, and a
        # parse-failed section's model-inferred status is replaced too: its
        # report carries findings but no verdict of its own.
        def _sid_of(rk):
            _m = re.search(r'(\d+\.\d+(?:\.\d+)?)\.md$', rk)
            return _m.group(1) if _m else None
        for _rk, _sid in parse_failed_sections:
            all_asvs_statuses[_sid] = {
                "status": "Not determined",
                "title": (all_asvs_statuses.get(_sid) or {}).get("title", ""),
                "reason": "the audit could not split this section out of its bundle",
            }
        for _rk in reports:
            _sid = _sid_of(_rk)
            if _sid and _sid not in all_asvs_statuses:
                all_asvs_statuses[_sid] = {
                    "status": "Not determined",
                    "title": "",
                    "reason": ("its findings could not be extracted"
                               if _rk in extraction_errors
                               else "no status was extracted for it"),
                }

        # SECTIONS WITH NO REPORT. A section whose audit failed writes no
        # report, so it was absent from every table: on a 17k-file gateway all of
        # chapter 8 (authorization, 4 sections) failed and the report said 65
        # sections audited with no word about the other 4.
        _have_sids = {_sid_of(_rk) for _rk in reports}
        not_audited = {}
        for _sid in sorted(set(section_filter) | set(failed_reasons)):
            if _sid not in _have_sids:
                not_audited[_sid] = failed_reasons.get(_sid) or "no report was written for it"
                all_asvs_statuses[_sid] = {"status": "Not audited", "title": "",
                                           "reason": not_audited[_sid]}
        if not_audited:
            print(f"  {len(not_audited)} section(s) not audited: "
                  f"{', '.join(list(not_audited)[:10])}", flush=True)

        # POSITIVE CONTROLS vs ACCEPTED BY DESIGN. The relevance filter turns
        # a finding it drops under the project's security model into a
        # "promoted positive control" whose evidence reads "Dropped finding
        # <id>". That is a design assumption, not a control the audit saw;
        # listed with the controls it read as one ("TLS delegated to the
        # operator" as a positive control). Kept, in a list of its own.
        all_positive_controls = []
        by_design_controls = []
        for domain, data in domain_consolidated.items():
            for ctrl in data.get("positive_controls", []):
                ctrl["_domain"] = domain
                _ev = f"{ctrl.get('evidence') or ''} {ctrl.get('control') or ''}"
                if re.search(r"\bdropped finding\b", _ev, re.I):
                    by_design_controls.append(ctrl)
                else:
                    all_positive_controls.append(ctrl)

        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        for f in all_findings:
            sev = f.get("severity", "Informational")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # n_actionable excludes Informational findings — those are recorded in
        # the consolidated report but deliberately not turned into issues.md
        # entries (they don't warrant GitHub tickets). Defined here so the
        # executive-summary metadata table, the deterministic cross-ref
        # footer, and the issues.md preamble can all reference the same
        # value without recomputing.
        n_actionable = len(all_findings) - severity_counts.get("Informational", 0)

        # The commit hash lives in `output_directory`, by convention as the
        # trailing path segment (e.g. "ASVS/reports/airflow/task-sdk/6431cd1").
        # The previous code searched `directories[0]`, but that's a discovered
        # domain name like "sentry_integration", not a path — so commit_info
        # always fell through to "N/A". We scan output_directory in reverse so
        # the trailing hash-shaped segment wins; a path component would have
        # to be entirely hex and 7+ chars to false-positive, which the usual
        # repo/component names (airflow-core, task-sdk, etc.) can't satisfy
        # because they contain hyphens or non-hex letters.
        # TAKE IT FROM source_id FIRST. The orchestrator passes
        # "owner/repo[/path] @ commit_hash" -- the sha, authoritatively, from
        # the GitHub API call that resolved the branch. Scanning the output
        # directory for it was always a guess, and the guess stopped working
        # when the directory convention gained the repo-and-date prefix:
        # "project-2026-10-29-451bc73" is not an entirely-hex segment, so the
        # scan fell through and every report of that shape said "Commit: N/A"
        # while metadata.yml beside it carried the sha. A report that cannot
        # name the commit it audited is not a report about anything.
        commit_info = "N/A"
        if source_id and " @ " in source_id:
            _c = source_id.split(" @ ", 1)[1].strip()
            if _c and _c.lower() != "latest":
                commit_info = _c
        if commit_info == "N/A":
            # Fallback for a direct invoke with no source_id. Accept a
            # trailing hex token inside a composite segment as well as a
            # whole-segment hash, so both directory conventions resolve.
            for part in reversed(output_directory.split("/")):
                if len(part) >= 7 and re.match(r'^[0-9a-f]+$', part):
                    commit_info = part
                    break
                _m = re.search(r'[-_]([0-9a-f]{7,40})$', part)
                if _m:
                    commit_info = _m.group(1)
                    break
        if commit_info == "N/A":
            print("  WARN: no commit hash available from source_id or "
                  "output_directory; the report will say N/A", flush=True)

        # Findings go to memory from the match step (asvs_compare_open_issues_prs),
        # not from here: it knows which are new, which an earlier scan found,
        # and which a person already decided (scans that remember).

        findings_by_severity = {}
        for f in all_findings:
            findings_by_severity.setdefault(f.get("severity", "Informational"), []).append(f)

        # Executive summary (Opus)
        print(f"Generating executive summary...")
        severity_scope = f"Severity threshold: {severity_threshold} and above" if severity_threshold else "Severity threshold: none (all findings included)"

        # Build the display identifier for the audited source. `source_id`
        # from the orchestrator looks like "owner/repo[/path] @ commit_hash";
        # for the Repository field we want just the path (the commit hash
        # is rendered as its own Commit field). Fall back to owner/repo —
        # the PUBLISHING target — only when source_id wasn't passed, which
        # is the legacy / direct-invoke case. The previous behaviour
        # unconditionally used owner/repo, which produced report titles
        # naming the wrong project (the output runbooks repo instead of
        # the audited code).
        source_display = source_id.split(" @ ", 1)[0] if source_id else f"{owner}/{repo}"

        exec_summary_prompt = f"""Generate the opening sections of a security audit consolidated report in Markdown.

Audit scope: up to {level}
{severity_scope}

Repository: {source_display}
Directories: {', '.join(directories)}
ASVS Version: {ASVS_SPEC_VERSION}
ASVS Level: {level}
{severity_scope}
Commit: {commit_info}
Date: {audit_date}
Auditor: Tooling Agents
Source reports: {total_reports}
Total findings: {len(all_findings)}
Actionable issues: {n_actionable}

Severity: High={severity_counts.get('High',0)}, Medium={severity_counts.get('Medium',0)}, Low={severity_counts.get('Low',0)}, Info={severity_counts.get('Informational',0)}
{("Sections NOT audited (their audit failed; say so in the ASVS Level Coverage prose): " + ", ".join(not_audited)) if not_audited else ""}

Finding titles:
"""
        for f in all_findings:
            lvs = ", ".join(f.get("asvs_levels", []))
            exec_summary_prompt += f"- [{f.get('severity')}] [{lvs}] {f.get('global_id')}: {f.get('title')} (ASVS: {', '.join(f.get('asvs_sections', []))})\n"

        exec_summary_prompt += f"""
Positive controls: {json.dumps(all_positive_controls[:50], indent=2, default=str)}

Generate ONLY:
1. The report title as a single H1 line in this EXACT form (do not paraphrase,
   add subtitles, alternative phrasings, or any taglines):
   `# Security Audit Consolidated Report — {source_display}`
2. Report Metadata table with these rows in this exact order:
   Repository, {"Branch, " if branch else ""}ASVS Version, ASVS Level, Severity Threshold, Commit, Date, Auditor,
   Source Reports, Total Findings{", Actionable Issues" if n_actionable != len(all_findings) else ""}.
   Use `{source_display}` for the Repository cell.
   {"Use exactly `" + branch + "` for the Branch cell." if branch else ""}
   Use exactly `{ASVS_SPEC_VERSION}` for the ASVS Version cell. Do NOT write a
   version from memory and do NOT prefix it with "v" -- every other mention of
   the standard in this report comes from the same string.
   Use exactly `{commit_info}` for the Commit cell. Do NOT write "N/A",
   "unknown", "latest" or a shortened form: the value given is the commit the
   audit actually ran against.
   Use exactly `{len(all_findings)}` for the Total Findings cell.
   {"Use exactly `" + str(n_actionable) + "` for the Actionable Issues cell." if n_actionable != len(all_findings) else ""}
   {"Below the metadata table, add one italicised line: *Informational findings are recorded in this report but not opened as GitHub issues — see issues.md for the " + str(n_actionable) + " actionable items.*" if n_actionable != len(all_findings) else ""}
3. Executive Summary, in this exact structure:
   - "### Severity Distribution" heading, followed by a count-only
     table with EXACTLY these columns:
         | Severity | Count |
         |----------|-------|
         | High     | <n>   |
         | Medium   | <n>   |
         | Low      | <n>   |
         | Info     | <n>   |
     DO NOT include a Percentage column. DO NOT include a Total row.
     DO NOT add percentages anywhere else in the executive summary.
     Percentages of finding severities are not useful information
     for the reader and create confusion when the public variant of
     this report zeroes selected counts. Count-only is the only
     supported shape.
   - "### ASVS Level Coverage" heading with 1-2 sentences of prose.
   - "### Top 5 Risks" heading, followed by a numbered list (1.
     through 5.) of the highest-impact findings. For each item, use
     EXACTLY this shape:
         N. **<short title>** [<Severity>] (FINDING-NNN) — <one-sentence summary>
     where FINDING-NNN is that finding's id from the list above.
     Severity goes in square brackets at the END of the bold title,
     OUTSIDE any inline parentheticals. Do NOT embed severity inside
     the title in parens (e.g., do not write "Title (Critical)") —
     downstream redaction relies on the bracketed-suffix shape.
   - "### Positive Controls Observed" heading with the bulleted list
     or table of positive controls.

End with ---."""

        _heavy_exec = tier("HEAVY", max_tokens=HEAVY_MAX_TOKENS_OVERRIDE,
                           timeout=HEAVY_TIMEOUT_OVERRIDE)
        exec_result, _ = await call_llm(provider=_heavy_exec["provider"],
            model=_heavy_exec["model"],
            messages=[{"role": "user", "content": exec_summary_prompt}],
            parameters=_heavy_exec["params"], timeout=_heavy_exec["timeout"], **_stream_kw(_heavy_exec))
        exec_result = sanitize_md_html(exec_result)

        # The counts are known exactly; the table is not the model's to write.
        _sev_tbl = ("### Severity Distribution\n\n| Severity | Count |\n|----------|-------|\n"
                    + "".join(f"| {_lab} | {severity_counts.get(_k, 0)} |\n" for _lab, _k in
                              (("High", "High"), ("Medium", "Medium"),
                               ("Low", "Low"), ("Info", "Informational"))))
        exec_result, _n_sev = re.subn(
            r"(?ms)^###\s+Severity Distribution\s*\n.*?(?=^#{2,3}\s)",
            lambda _m: _sev_tbl + "\n", exec_result, count=1)
        if not _n_sev:
            print("  WARN: executive summary has no Severity Distribution heading; "
                  "table not replaced", flush=True)
        if not_audited:
            _na_note = (f"\n> **{len(not_audited)} section(s) were not audited** because their audit "
                        f"failed: {', '.join(not_audited)}. Their requirements are unverified; "
                        f"see *Sections Not Audited* in the Level Coverage Analysis.\n\n")
            exec_result = re.sub(r"(?m)^(###\s+Severity Distribution)", lambda _m: _na_note + _m.group(1),
                                 exec_result, count=1)

        # Findings (Sonnet, batched)
        FINDING_FORMAT = """For each finding: #### FINDING-NNN: Title, attribute table (Severity, ASVS Level(s), CWE, ASVS sections, Files, Source Reports, Related), Description, Remediation. Use emojis: 🔴 Critical, 🟠 High, 🟡 Medium, 🔵 Low, ⚪ Info. Separate with ---. Every code block MUST have BOTH its opening ``` and its closing ```: a block left open swallows the rest of the report. A fence must be ALONE on its line -- an opening ``` is the first thing on the line, a closing ``` has nothing after it. Never put a fenced block inside a sentence: for code mentioned mid-sentence use single backticks instead.

For multi-value table cells (Files, Source Reports, etc.): use ", " (comma-space) to separate values within a single cell. NEVER use HTML <br> tags inside table cells. NEVER use newlines inside table cells. If the list is long, separate with ", " on a single line — markdown tables don't render multi-line cells reliably across viewers (especially GitHub)."""

        findings_md_parts = []
        MAX_PER_BATCH = 30
        sev_section_names = {"High": "2.1 High", "Medium": "2.2 Medium", "Low": "2.3 Low", "Informational": "2.4 Informational"}

        # FINDINGS ARE RENDERED IN CODE. This step gave the model the
        # finding JSON and asked for markdown in a fixed shape -- heading,
        # attribute table, description, remediation -- 30 findings to a call,
        # one call after another, at MEDIUM's 32,000-token merge budget. That
        # is the findings written out once more, after the domain merge
        # already wrote them, and the model's only freedom was to drop some
        # (the backstop below exists because it did) or damage a fence.
        # ASVS_RENDER_FINDINGS=llm restores the model rendering.
        _SEV_EMOJI = {"Critical": "\U0001F534 Critical", "High": "\U0001F7E0 High",
                      "Medium": "\U0001F7E1 Medium", "Low": "\U0001F535 Low",
                      "Informational": "\u26AA Info"}

        def _cell(v):
            return " ".join(str(v or "").split()).replace("|", "\\|")

        def _files_cell(f):
            out = []
            for _af in f.get("affected_files", []) or []:
                if isinstance(_af, dict):
                    _p = str(_af.get("file") or "").strip()
                    _l = str(_af.get("line") or "").strip()
                    if _p and _l and _l.lower() not in ("n/a", "null", "none", "-") and not re.search(r":\d", _p):
                        _p = f"{_p}:{_l}"
                else:
                    _p = str(_af).strip()
                if _p and _p not in out:
                    out.append(_p)
            return ", ".join(out)

        def _balanced(text):
            _n = sum(1 for _l in str(text or "").split("\n") if _l.lstrip().startswith("```"))
            return str(text or "").rstrip() + ("\n```" if _n % 2 else "")

        def _render_finding_md(f):
            sev = f.get("severity") or "Medium"
            row = " | ".join(_cell(x) for x in (
                _SEV_EMOJI.get(sev, sev),
                ", ".join(f.get("asvs_levels") or []) or "-",
                f.get("cwe") if f.get("cwe") not in (None, "", "null") else "N/A",
                ", ".join(f.get("asvs_sections") or []) or "-",
                _files_cell(f) or "-",
                ", ".join(str(x).rsplit("/", 1)[-1] for x in (f.get("source_reports") or [])) or "-",
                ", ".join(f.get("related_findings") or []) or "None"))
            return (f"#### {f.get('global_id')}: {' '.join(str(f.get('title') or 'Untitled').split())}\n\n"
                    "| Severity | ASVS Level(s) | CWE | ASVS sections | Files | Source Reports | Related |\n"
                    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n"
                    f"| {row} |\n\n"
                    + ("*The audit rated this Critical. Critical is set only by a person's "
                       "review, so it is reported as High until someone confirms it.*\n\n"
                       if f.get("model_severity") == "Critical" else "")
                    + f"**Description**\n{_balanced(f.get('description') or '-')}\n\n"
                    f"**Remediation**\n{_balanced(f.get('recommended_remediation') or '-')}\n\n---\n")

        _render_mode = (os.environ.get("ASVS_RENDER_FINDINGS") or "code").strip().lower()
        for sev in ["High", "Medium", "Low", "Informational"]:
            sev_findings = findings_by_severity.get(sev, [])
            if not sev_findings:
                # Every severity gets its subsection, so a reader sees "none"
                # rather than wondering where 2.1 went.
                findings_md_parts.append(f"### {sev_section_names[sev]}\n\n*None.*\n")
                continue
            if _render_mode != "llm":
                findings_md_parts.append(sanitize_md_html(
                    f"### {sev_section_names[sev]}\n\n"
                    + "\n".join(_render_finding_md(f) for f in sev_findings)))
                continue
            for sb_idx in range(0, len(sev_findings), MAX_PER_BATCH):
                batch = sev_findings[sb_idx:sb_idx + MAX_PER_BATCH]
                is_first = (sb_idx == 0)
                prompt = f"""Format these {len(batch)} {sev} findings into Markdown.\n{FINDING_FORMAT}\n{"Start with: ### " + sev_section_names[sev] if is_first else "Continue. No header."}\n\n{json.dumps(batch, indent=2, default=str)}\n\nGenerate ALL {len(batch)} findings with full detail."""
                # A dropped batch costs every finding in it. On run
                # 2026-10-05 the body held 76 of 101 findings: FINDING-075
                # through 099 -- a whole 30-finding Low batch and part of
                # another -- were counted in every table and absent from the
                # report, because a failed call left findings_md_parts short
                # and nothing checked. Retry, then verify the batch actually
                # rendered the findings it was given.
                _rendered = None
                for _attempt in range(1, RENDER_ATTEMPTS + 1):
                    try:
                        result, _ = await call_llm(provider=MEDIUM["provider"], model=MEDIUM["model"],
                            messages=[{"role": "user", "content": prompt}],
                            parameters=_merge["params"], timeout=_merge["timeout"], **_stream_kw(_merge))
                        _err = None
                    except Exception as _e:
                        result, _err = None, _e
                    _got = set(re.findall(r"#### (FINDING-\d+)", result or ""))
                    _want_ids = {f.get("global_id") for f in batch if f.get("global_id")}
                    if result and _want_ids and _want_ids.issubset(_got):
                        _rendered = sanitize_md_html(result)
                        break
                    _why = (f"{type(_err).__name__}: {_err}" if _err
                            else f"rendered {len(_got & _want_ids)} of {len(_want_ids)} findings")
                    if _attempt < RENDER_ATTEMPTS:
                        print(f"  {sev} batch {sb_idx // MAX_PER_BATCH + 1} attempt {_attempt} "
                              f"incomplete ({_why}); retrying in 10s", flush=True)
                        await asyncio.sleep(10)
                    else:
                        print(f"  WARNING {sev} batch {sb_idx // MAX_PER_BATCH + 1} incomplete "
                              f"after {RENDER_ATTEMPTS} attempt(s) ({_why}); "
                              f"rendering those findings directly", flush=True)
                        # Keep a partial answer: whatever it did render is
                        # better written than the fallback below.
                        if result:
                            _rendered = sanitize_md_html(result)
                if _rendered:
                    # BALANCE EACH FINDING'S OWN BLOCK. A renderer that emits
                    # an odd number of fence lines for one finding leaves the
                    # next finding inside a code block -- 34 lines of
                    # FINDING-002 vanished that way on run 7a695d9. Closing it
                    # here is bounded by this finding's text, so unlike a
                    # repair of the assembled report it cannot shift parity for
                    # anything downstream.
                    _nf = sum(1 for _l in _rendered.split("\n")
                              if _l.lstrip().startswith("```"))
                    if _nf % 2:
                        print(f"    WARN: rendered batch has {_nf} fence line(s) "
                              f"(odd); closing the last block so the next "
                              f"finding is not swallowed", flush=True)
                        _rendered = _rendered.rstrip() + "\n```\n"
                    findings_md_parts.append(_rendered)

        # BACKSTOP. Whatever the model failed to render, write out from the
        # structured findings. These are the same fields the tail sections
        # use, so a reader loses the model's prose but keeps the finding, its
        # severity, its requirements, its files and its remediation -- rather
        # than a report whose tables reference sections that do not exist.
        _body_so_far = "\n\n".join(findings_md_parts)
        _present = set(re.findall(r"#### (FINDING-\d+)", _body_so_far))
        _absent = [f for f in all_findings
                   if f.get("global_id") and f.get("global_id") not in _present]
        if _absent:
            print(f"  Rendering {len(_absent)} finding(s) the model omitted: "
                  f"{', '.join(f.get('global_id') for f in _absent[:8])}"
                  + (" ..." if len(_absent) > 8 else ""), flush=True)
            _parts = ["### Findings rendered without narrative formatting\n",
                      "*The formatting step did not return these findings; they are written "
                      "here directly from the finding data.*\n"]
            for f in _absent:
                _files = []
                for _af in f.get("affected_files", []) or []:
                    _files.append(_af.get("file", "") if isinstance(_af, dict) else str(_af))
                _parts.append(
                    f"#### {f.get('global_id')}: {f.get('title', 'Untitled')}\n\n"
                    f"| Severity | ASVS Level(s) | CWE | ASVS sections | Files |\n"
                    f"| --- | --- | --- | --- | --- |\n"
                    f"| {f.get('severity', '?')} | {', '.join(f.get('asvs_levels', []) or []) or '-'} "
                    f"| {f.get('cwe') or '-'} | {', '.join(f.get('asvs_sections', []) or []) or '-'} "
                    f"| {', '.join('`' + x + '`' for x in _files) or '-'} |\n\n"
                    f"**Description**\n\n{f.get('description', '') or '-'}\n\n"
                    f"**Remediation**\n\n{f.get('recommended_remediation', '') or '-'}\n\n---\n")
            findings_md_parts.append(sanitize_md_html("\n".join(_parts)))

        # ============================================================
        # Tail sections (deterministic — no LLM)
        # ============================================================
        # Sections 4, 5, 6 used to be LLM-generated from a minimal data
        # summary, which produced four distinct hallucination classes:
        #
        # 1. Cross-Reference Matrix "Affected Components" column was
        #    invented. The data summary fed to the LLM didn't include
        #    finding.affected_files, so the model filled the cell with
        #    plausible-sounding paths (e.g. FAB provider files cited
        #    for SimpleAuthManager findings, www/ paths cited for
        #    api_fastapi findings). Reader trusted them and they were
        #    wrong.
        # 2. ASVS Compliance Summary chapter headers used ASVS v4 names
        #    paired with v5 section numbers ("V7: Error Handling and
        #    Logging" labelling rows for 7.2.x Session Management).
        #    The model defaulted to training-data chapter titles
        #    rather than the actual chapter_name values loaded into
        #    chapters_cache during PHASE-load.
        # 3. Total Unique Findings footer was off by one ("7 Low, 2
        #    Medium" when the actual count was 8 Low + 2 Medium = 10).
        #    The LLM was re-counting from a partial JSON instead of
        #    reading severity_counts which is exact.
        # 4. Per-requirement "Notes" cells contained prose like "Jinja2
        #    auto-escaping enabled" with no evidence anywhere in the
        #    extracted audit data — the extraction schema doesn't
        #    capture per-section reasoning, so any prose there was
        #    fabricated.
        #
        # Everything below now reads from data we already have:
        #   - asvs_context[req_id]: req_description, section_name,
        #     chapter_name, level — loaded from the 'asvs' namespace
        #     at the start of this phase.
        #   - all_findings: full finding objects including
        #     affected_files, related_findings, asvs_sections.
        #   - all_asvs_statuses: per-requirement Pass/Partial/N/A/Fail
        #     status from the per-section extracted reports.
        #   - all_positive_controls: per-domain control list from the
        #     per-section extracted reports.
        #   - severity_counts: exact counts already computed above.
        #
        # The Notes column shows ONLY "See FINDING-XXX" cross-references
        # when a finding maps to the requirement. We don't synthesize
        # any other prose: the per-section reports in
        # audit-reports-filtered:* are the source of audit reasoning
        # and the reader can consult them directly.

        tail_lines = []

        # A bare <token> or <key> in a table cell is an HTML tag to GitHub,
        # which drops it ("Authorization: Bearer  headers"). Escape it
        # outside code spans.
        def _no_tags(t):
            return re.sub(r"(`[^`]*`)|<",
                          lambda m: m.group(1) if m.group(1) else "&lt;", str(t or ""))

        # --- Section 4: Positive Security Controls ---
        tail_lines.append("## 3. Positive Security Controls")
        tail_lines.append("")
        if all_positive_controls:
            tail_lines.append("| Domain | Control | Evidence Source | Supporting Files |")
            tail_lines.append("|--------|---------|-----------------|------------------|")
            for ctrl in all_positive_controls:
                d_raw = ctrl.get("_domain", "") or ""
                d_disp = d_raw.replace("_", " ").title() if d_raw else "—"
                control = _no_tags(ctrl.get("control") or "").replace("|", "\\|").replace("\n", " ").strip()
                evidence = _no_tags(ctrl.get("evidence") or "").replace("|", "\\|").replace("\n", " ").strip()
                files_raw = ctrl.get("files", []) or []
                files_str = ", ".join(str(f).replace("|", "\\|") for f in files_raw if str(f).strip()) or "—"
                tail_lines.append(f"| {d_disp} | {control or '—'} | {evidence or '—'} | {files_str} |")
        else:
            tail_lines.append("*No positive controls recorded for this audit.*")
        if by_design_controls:
            tail_lines.append("")
            tail_lines.append("### Accepted by Design")
            tail_lines.append("")
            tail_lines.append(
                "Findings the relevance filter dropped because the project's security "
                "model puts them out of scope. These are design assumptions, not controls "
                "the audit observed.")
            tail_lines.append("")
            tail_lines.append("| Domain | Assumption | Dropped finding |")
            tail_lines.append("|--------|------------|-----------------|")
            for ctrl in by_design_controls:
                d_raw = ctrl.get("_domain", "") or ""
                d_disp = d_raw.replace("_", " ").title() if d_raw else "—"
                control = _no_tags(ctrl.get("control") or "").replace("|", "\\|").replace("\n", " ").strip()
                evidence = re.sub(r"(?i)^\s*dropped finding\s*", "",
                                  (ctrl.get("evidence") or "")).replace("|", "\\|").replace("\n", " ").strip()
                tail_lines.append(f"| {d_disp} | {control or '—'} | {evidence or '—'} |")
        tail_lines.append("")
        tail_lines.append("---")
        tail_lines.append("")

        # --- Section 5: ASVS Compliance Summary ---
        # Iterate audited requirement IDs in numeric order; group rows
        # under chapter headers pulled from asvs_context['chapter_name'].
        tail_lines.append("## 4. ASVS Compliance Summary")
        tail_lines.append("")
        tail_lines.append("| ASVS ID | Requirement Title | Status | Notes |")
        tail_lines.append("|---------|-------------------|--------|-------|")

        def _req_sort_key(rid):
            try:
                return tuple(int(p) for p in rid.split("."))
            except ValueError:
                # Malformed ids sort to the end rather than crashing.
                return (10**6,)

        # Reverse index: requirement id -> list of finding IDs that
        # reference it. Used only to fill the "Notes" column with
        # "See FINDING-..." references; never as a basis for prose.
        req_to_findings = {}
        for f in all_findings:
            for s in f.get("asvs_sections", []) or []:
                req_to_findings.setdefault(s, []).append(f["global_id"])

        audited_reqs = sorted(all_asvs_statuses.keys(), key=_req_sort_key)
        # PASS ROWS ARE COUNTED, NOT LISTED. This table printed the full
        # requirement text for every audited requirement: 92k of weblib's
        # 130k-character consolidated.md, nearly every row reading Pass. The
        # rows a reader acts on are the others. ASVS_COMPLIANCE_TABLE=full
        # lists every requirement again.
        _table_full = (os.environ.get("ASVS_COMPLIANCE_TABLE") or "failing").strip().lower() == "full"
        _passed_hidden = 0
        if not _table_full:
            _shown = [r for r in audited_reqs
                      if (all_asvs_statuses.get(r) or {}).get("status") != "Pass"]
            _passed_hidden = len(audited_reqs) - len(_shown)
            audited_reqs = _shown
        current_chapter = None
        for rid in audited_reqs:
            ctx = asvs_context.get(rid, {}) or {}
            chapter_id = rid.split(".", 1)[0] if "." in rid else rid
            if chapter_id != current_chapter:
                ch_name = ctx.get("chapter_name", "")
                header = f"**V{chapter_id}: {ch_name}**" if ch_name else f"**V{chapter_id}**"
                tail_lines.append(f"| {header} | | | |")
                current_chapter = chapter_id

            entry = all_asvs_statuses[rid] or {}
            status_raw = entry.get("status", "Unknown")
            status_display = f"**{status_raw}**"
            title = (ctx.get("req_description") or entry.get("title") or "").replace("|", "\\|").replace("\n", " ").strip()
            finding_refs = req_to_findings.get(rid, [])
            notes = ("See " + ", ".join(finding_refs)) if finding_refs else ""
            if entry.get("reason"):
                notes = (f"Not determined: {entry['reason']}; see Level Coverage Analysis"
                         + (f". {notes}" if notes else ""))
            tail_lines.append(f"| {rid} | {title} | {status_display} | {notes} |")

        # Status counts — deterministic.
        n_pass = sum(1 for v in all_asvs_statuses.values() if (v or {}).get("status") == "Pass")
        n_partial = sum(1 for v in all_asvs_statuses.values() if (v or {}).get("status") == "Partial")
        n_na = sum(1 for v in all_asvs_statuses.values() if (v or {}).get("status") in ("N/A", "Not Applicable"))
        n_fail = sum(1 for v in all_asvs_statuses.values() if (v or {}).get("status") in ("Fail", "Failed", "Open"))
        n_total = len(all_asvs_statuses)
        n_nd = sum(1 for v in all_asvs_statuses.values() if (v or {}).get("status") == "Not determined")
        n_other = n_total - n_pass - n_partial - n_na - n_fail - n_nd

        if _passed_hidden:
            tail_lines.append("")
            tail_lines.append(f"*{_passed_hidden} requirement(s) with status Pass are counted "
                              f"below and not listed.*")
        tail_lines.append("")
        tail_lines.append("**Summary Statistics:**")
        if n_total > 0:
            tail_lines.append(f"- **Pass**: {n_pass} requirements ({n_pass * 100 / n_total:.1f}%)")
            tail_lines.append(f"- **Partial**: {n_partial} requirements ({n_partial * 100 / n_total:.1f}%)")
            tail_lines.append(f"- **N/A**: {n_na} requirements ({n_na * 100 / n_total:.1f}%)")
            tail_lines.append(f"- **Fail**: {n_fail} requirements ({n_fail * 100 / n_total:.1f}%)")
            if n_nd > 0:
                tail_lines.append(f"- **Not determined**: {n_nd} requirements ({n_nd * 100 / n_total:.1f}%)")
            if n_other > 0:
                tail_lines.append(f"- **Other / Unknown**: {n_other} requirements ({n_other * 100 / n_total:.1f}%)")
        else:
            tail_lines.append("- *No audited requirements.*")
        tail_lines.append("")
        tail_lines.append("---")
        tail_lines.append("")

        # --- Section 6: Cross-Reference Matrix ---
        # One row per finding. "Affected Components" is rendered
        # VERBATIM from finding.affected_files — no model in the loop.
        tail_lines.append("## 5. Cross-Reference Matrix")
        tail_lines.append("")
        if all_findings:
            tail_lines.append("| Finding ID | Severity | ASVS Requirements | Related Findings | Affected Components |")
            tail_lines.append("|------------|----------|-------------------|------------------|---------------------|")
            for f in all_findings:
                gid = f["global_id"]
                sev = f.get("severity", "Unknown")
                asvs_reqs = ", ".join(f.get("asvs_sections", []) or []) or "—"
                related = ", ".join(f.get("related_findings", []) or []) or "—"
                # affected_files entries are dicts {"file": "path:line"}
                # in the normal path and bare strings in older / fallback
                # paths — handle both.
                affected = []
                for af in (f.get("affected_files") or []):
                    val = af.get("file", "") if isinstance(af, dict) else str(af)
                    val = (val or "").strip()
                    if val:
                        affected.append(val.replace("|", "\\|"))
                affected_str = ", ".join(affected) or "—"
                tail_lines.append(f"| {gid} | {sev} | {asvs_reqs} | {related} | {affected_str} |")
        else:
            tail_lines.append("*No findings to cross-reference.*")

        # Severity totals footer — sourced from severity_counts which
        # was computed by iterating all_findings, so it's tautologically
        # consistent with the rows above. Previously the LLM re-counted
        # from its own partial summary and got it wrong by one.
        crit = severity_counts.get("Critical", 0)
        high = severity_counts.get("High", 0)
        med = severity_counts.get("Medium", 0)
        low = severity_counts.get("Low", 0)
        info = severity_counts.get("Informational", 0)
        n_findings_total = crit + high + med + low + info
        tail_lines.append("")
        tail_lines.append(
            f"**Total Unique Findings**: {n_findings_total} "
            f"({high} High, {med} Medium, {low} Low, {info} Info)"
        )
        # When there are Informational findings, surface the actionable
        # count here so a reader who notices the consolidated.md total
        # doesn't match issues.md isn't left wondering. Suppressed when
        # info == 0 to keep the output clean for the common case.
        if info > 0:
            n_act = n_findings_total - info
            tail_lines.append("")
            tail_lines.append(
                f"*{n_act} of {n_findings_total} are actionable. "
                f"Informational findings are recorded here but not opened "
                f"as GitHub issues; see issues.md for the {n_act} actionable items.*"
            )

        # --- Severity Calibration Review (deterministic) ---
        # Surfaces same-CWE / same-area findings that received different
        # severities, so an inflated or deflated label gets a human second
        # look. Does not change any severity; review-only.
        if severity_calibration_flags:
            tail_lines.append("")
            tail_lines.append("---")
            tail_lines.append("")
            tail_lines.append("## 6. Severity Calibration Review")
            tail_lines.append("")
            tail_lines.append(
                "The following groups contain findings of the **same CWE in the "
                "same code area** that were assigned **different severities**. "
                "Divergence can be legitimate (genuinely different exploitability), "
                "but it is also the classic shape of a miscalibrated label — e.g. "
                "one finding rated Critical by impact reflex while its siblings of "
                "the same class are Medium. Review each group and confirm the "
                "spread is justified or align the outliers. *No severities were "
                "changed automatically.*")
            tail_lines.append("")
            for fl in severity_calibration_flags:
                tail_lines.append(
                    f"### {fl['cwe']} in `{fl['area']}` — "
                    f"severities: {', '.join(fl['severities'])}")
                tail_lines.append("")
                tail_lines.append("| Finding | Severity | Title |")
                tail_lines.append("|---------|----------|-------|")
                for m in fl["findings"]:
                    title = (m["title"] or "").replace("|", "\\|")
                    tail_lines.append(f"| {m['id']} | {m['severity']} | {title} |")
                tail_lines.append("")

        tail_result = "\n".join(tail_lines)

        # Assemble
        # SECTION NUMBERS. The report opened with an unnumbered Executive
        # Summary and jumped to "3. Findings" (sections 1 and 2 belonged to an
        # older layout), and a severity with no findings simply had no
        # subsection, so "3.1" was missing whenever nothing was Critical.
        # Sections now run 1 to 7 (6 only when there is a calibration review).
        exec_result = re.sub(r"(?m)^##\s+(?:\d+\.\s*)?Executive Summary\s*$",
                             "## 1. Executive Summary", exec_result, count=1)
        # WHAT WAS READ, said before the findings and in code, so no model can
        # leave it out or round it off.
        _read_note = ""
        try:
            _cv = json.loads(coverage_raw) if coverage_raw else {}
        except Exception:
            _cv = {}
        if _cv.get("auditable"):
            _read_note = (
                "\n\n### What Was Read\n\n"
                f"Of {_cv['auditable']:,} source files, {_cv.get('whole', 0):,} were read in full, "
                f"{_cv.get('part', 0):,} in part and {_cv.get('declarations', 0):,} by their declarations "
                f"only. **{_cv.get('unread', 0):,} were not read.** Each file was read for some of the "
                "requirements, not all of them. A requirement with no finding means none was found in "
                "the code that was read. The files are listed in `_coverage.md`.")
            if _cv.get("no_detail"):
                _read_note += (f" ({_cv['no_detail']} audit call(s) did not report what they read, so "
                               "the number not read may be lower.)")
            if _cv.get("withdrawn"):
                _read_note += (f"\n\n{_cv['withdrawn']:,} finding(s) that said something was missing were "
                               "withdrawn after a check against the source; they are listed with the "
                               "control that was found in `_withdrawn_findings.md`.")
        consolidated_md = exec_result.rstrip() + _read_note + "\n\n## 2. Findings\n\n" + "\n\n".join(findings_md_parts) + "\n\n---\n\n" + tail_result

        # Last section: Level Coverage (deterministic)
        _lc_num = 7 if severity_calibration_flags else 6
        s7 = [f"\n\n## {_lc_num}. Level Coverage Analysis\n", f"\n**Audit scope:** up to {level}\n"]
        if severity_threshold:
            s7.append(f"**Severity threshold:** {severity_threshold} and above\n")
        s7.append("| Level | Sections Audited | Findings Found |")
        s7.append("|-------|-----------------|----------------|")
        for lv_name, lv_num in [("L1", 1), ("L2", 2), ("L3", 3)]:
            if lv_num > max_level_num:
                continue
            lv_sections = sum(1 for rk, ext in all_extracted.items() if get_asvs_level(ext.get("asvs_section", "")) == lv_name)
            lv_findings = [f for f in all_findings if lv_name in f.get("asvs_levels", [])]
            s7.append(f"| {lv_name} | {lv_sections} | {len(lv_findings)} |")
        s7.append(f"\n**Total consolidated findings: {len(all_findings)}**")

        # COVERAGE CAVEAT IN THE ARTIFACT, not only in the log. A reader
        # looking for how much of the code was actually read looks here.
        if partial_coverage_sections:
            _pc_ids = sorted(set(sid for _rk, sid in partial_coverage_sections))
            s7.append("\n\n### Sections With Partial Coverage\n")
            s7.append(
                f"\n**{len(_pc_ids)} of {len(all_extracted)} audited section(s) were "
                f"analysed without all of their in-scope files.** The analysis agent "
                f"lost one or more batches for these sections, so some of the code "
                f"they cover was never read. Findings reported for them stand; a "
                f"result of *no findings* does NOT mean the requirement was verified. "
                f"Re-run these before treating them as audited.\n")
            s7.append("\n" + ", ".join(f"`{s}`" for s in _pc_ids) + "\n")

        if extraction_errors:
            s7.append(f"\n\n### Reports Not Included in Consolidation")
            s7.append(f"\n{len(extraction_errors)} per-section report(s) could not be automatically extracted into this consolidated report. ")
            # Per-section reports are kept in the data store only, never
            # pushed to GitHub (see asvs_orchestrate's store_one), so the
            # GitHub link this table used to print was always a 404. Name
            # where the report really is.
            s7.append(f"Findings from these sections are in their per-section reports, kept in the "
                      f"gofannon data store (namespace `{reports_namespace_arg}`):\n")
            s7.append("| Section | Data store key |")
            s7.append("|---------|----------------|")
            for rk in sorted(extraction_errors):
                section_id = rk.replace(".md", "")
                directory = report_dirs.get(rk, directories[0] if directories else "")
                s7.append(f"| {section_id} | `{directory}/{rk}` |")

        if not_audited:
            s7.append("\n\n### Sections Not Audited\n")
            s7.append(f"\n**{len(not_audited)} section(s) in scope have no report**: their audit "
                      f"failed, so their requirements were not checked at all. Re-run them before "
                      f"treating this report as covering them.\n")
            s7.append("| Section | Why |")
            s7.append("|---------|-----|")
            for _sid, _why in not_audited.items():
                s7.append(f"| {_sid} | {_cell(_why)[:300]} |")

        if parse_failed_sections:
            _pf_ids = sorted(set(sid for _rk, sid in parse_failed_sections))
            s7.append("\n\n### Sections Without a Verdict\n")
            s7.append(
                f"\nThe audit could not split **{len(_pf_ids)}** section(s) out of their bundle's "
                f"analysis: the model discussed them without a heading for them. Their reports "
                f"carry the bundle's whole analysis, so findings attributed to them stand, but "
                f"no Pass/Fail/N/A verdict was made. They are listed as *Not determined* above; "
                f"re-run them before treating them as audited.\n")
            s7.append("\n" + ", ".join(f"`{s}`" for s in _pf_ids) + "\n")

        # NOBODY HAS REVIEWED THIS. metadata.yml beside the report records
        # sanity_check: PENDING, and a reader of the report never saw it. The
        # same fact as CVSS++'s VFY:U, in the place a reader actually looks.
        s7.append("\n\n### Review Status\n")
        s7.append(
            "\n**Sanity check: PENDING.** No person has reviewed this report. "
            "Every finding in it was produced by a language model and verified "
            "by nobody \u2014 see `_cvss_annotations.md`, where each finding "
            "carries `PRV:L` (provenance: language model) and `VFY:U` "
            "(verification: unverified). Treat a finding as a lead to check, "
            "not as a defect that has been established.\n")
        s7.append("\n*End of Consolidated Security Audit Report*")
        consolidated_md += "\n".join(s7)

        # Issues file
        informational_ids = set(f["global_id"] for f in all_findings if "informational" in f.get("severity","").lower())
        actionable = [f for f in all_findings if f["global_id"] not in informational_ids]

        ISSUE_FMT = """---\n## Issue: FINDING-NNN - Title\n**Labels:** bug, security, priority:sev\n**Description:**\n### Summary\n### Details\n### Remediation\n### Acceptance Criteria\n- [ ] Fixed\n- [ ] Test added\n### References\n### Priority"""

        # Deterministic preamble. The LLM used to emit "# Security Issues"
        # for the first batch and "Continue. No header." for the rest, which
        # meant the file had no way to surface the actionable-vs-total
        # split. Writing the header here, including the explanatory line
        # when there are Informational findings, lets a reader who sees
        # "Total Findings: N" in consolidated.md but only K issues here
        # understand why without having to find the run log.
        # DOES THIS PROJECT ACCEPT PUBLIC VULNERABILITY REPORTS?
        #
        # issues.md is a file of ready-to-paste GitHub issues. For a project
        # whose SECURITY.md directs suspected vulnerabilities to a private
        # address, pasting one is a disclosure against the project's own
        # policy -- and these findings are unverified, so it may be a
        # disclosure of something that is not even true.
        #
        # The pipeline already knew. asvs_security_profile reads the repo's
        # policy docs and the Rust profile carried, verbatim, under
        # "Documented Policies": "Reports suspected vulnerabilities privately
        # to security@apache.org; do not open public GitHub issues or pull
        # requests." Nothing downstream read it, so the run produced public
        # issue drafts and a cross-reference recommending them for filing.
        #
        # Deterministic phrase match over the synthesised profile, and the
        # matched phrase goes in the banner so a reader can check the call.
        _private_policy = ""
        _PRIVATE_MARKERS = (
            "do not open public", "not open a public", "no public github issue",
            "report privately", "reported privately", "privately to security@",
            "private reporting", "private vulnerability report",
            "security@apache.org", "do not file a public",
        )
        try:
            _audited = "/".join(str(source_display).split("/")[:2])
            if _audited and "/" in _audited:
                _prof = data_store.use_namespace(f"security_profile:{_audited}").get("profile.md")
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
            print(f"  WARN: could not read the security profile to check the "
                  f"disclosure policy ({type(_e).__name__}); issues.md will "
                  f"carry no policy banner", flush=True)
        if _private_policy:
            print("  disclosure policy: this project requires PRIVATE "
                  "reporting; issues.md will say so", flush=True)

        issues_parts = []
        n_info = len(all_findings) - len(actionable)
        if _private_policy:
            issues_parts.append(
                "> **DO NOT OPEN THESE AS PUBLIC ISSUES.**\n"
                ">\n"
                "> This project's own security policy requires private "
                "reporting:\n"
                ">\n"
                f"> > {_private_policy}\n"
                ">\n"
                "> Every finding below is unverified (`PRV:L`, `VFY:U` -- see "
                "`_cvss_annotations.md`). Filing one publicly would disclose a "
                "suspected vulnerability against the project's policy, and "
                "possibly one that is not real. Route anything you judge "
                "credible through the private channel named above. These "
                "drafts are triage material, not issues to file."
            )
        if n_info > 0:
            issues_parts.append(
                "# Security Issues\n\n"
                f"*{len(actionable)} actionable finding(s). {n_info} informational "
                f"finding(s) from the consolidated report are not opened as issues — "
                f"see consolidated.md for those.*"
            )
        else:
            issues_parts.append("# Security Issues")

        # ISSUES ARE RENDERED IN CODE TOO, for the same reason as the
        # findings above: a fixed template filled from the finding data,
        # which the model was rewriting 40 findings to a call. The fallback
        # that existed for a failed call is now the shape: summary, details,
        # remediation, acceptance criteria, references, priority.
        # ASVS_RENDER_ISSUES=llm restores the model rendering.
        def _render_issue_md(f):
            _desc = str(f.get("description") or "").strip()
            _first = re.split(r"(?<=[.!?])\s+|\n", _desc, maxsplit=1)[0] if _desc else ""
            _summary = _first if _first and not _first.lstrip().startswith("```") and len(_first) < 400 \
                else " ".join(str(f.get("title") or "").split())
            _refs = []
            if f.get("cwe") not in (None, "", "null", "N/A"):
                _refs.append(f"- {f.get('cwe')}")
            if f.get("asvs_sections"):
                _refs.append(f"- ASVS {', '.join(f.get('asvs_sections'))}")
            if _files_cell(f):
                _refs.append(f"- Files: {_files_cell(f)}")
            _sev = f.get("severity", "Medium")
            return (f"---\n\n## Issue: {f['global_id']} - {' '.join(str(f.get('title') or '').split())}\n\n"
                    f"**Labels:** bug, security, priority:{str(_sev).lower()}\n\n"
                    f"**Description:**\n\n### Summary\n{_summary}\n\n"
                    f"### Details\n{_balanced(_desc or '-')}\n\n"
                    f"### Remediation\n{_balanced(f.get('recommended_remediation') or '-')}\n\n"
                    f"### Acceptance Criteria\n- [ ] Fixed\n- [ ] Test added\n\n"
                    + ("### References\n" + "\n".join(_refs) + "\n\n" if _refs else "")
                    + f"### Priority\n{_sev}\n")

        if (os.environ.get("ASVS_RENDER_ISSUES") or "code").strip().lower() != "llm":
            issues_parts.append(sanitize_md_html("\n\n".join(_render_issue_md(f) for f in actionable)))
            actionable_for_model = []
        else:
            actionable_for_model = actionable
        for bi in range(0, len(actionable_for_model), 40):
            batch = actionable_for_model[bi:bi+40]
            # Header is now written above deterministically — tell the LLM
            # to start straight from the first finding's separator.
            prompt = f"""Generate GitHub issues for {len(batch)} findings.\n{ISSUE_FMT}\nDo not include a top-level heading. Start directly with the first finding's `---` separator.\n\n{json.dumps(batch, indent=2, default=str)}"""
            # Retries handled centrally. On exhaustion, fall back to the
            # deterministic per-finding format below so every issue still
            # gets rendered, just without LLM polish.
            try:
                result, _ = await call_llm(provider=MEDIUM["provider"], model=MEDIUM["model"],
                    messages=[{"role": "user", "content": prompt}],
                    parameters=_merge["params"], timeout=_merge["timeout"], **_stream_kw(_merge))
                result = sanitize_md_html(result)
                # Count how many issues were generated
                generated_ids = set(re.findall(r'FINDING-(\d{3})', result))
                expected_ids = set(f["global_id"].replace("FINDING-", "") for f in batch if "global_id" in f)
                missing_ids = expected_ids - generated_ids
                issues_parts.append(result)
                if missing_ids:
                    # Fill in missing issues with deterministic fallback
                    missing_findings = [f for f in batch if f.get("global_id", "").replace("FINDING-", "") in missing_ids]
                    fb = []
                    for f in missing_findings:
                        fb.append(f"---\n\n## Issue: {f['global_id']} - {sanitize_md_html(f.get('title',''))}\n\n**Labels:** bug, security, priority:{f.get('severity','Medium').lower()}\n\n**Description:**\n\n{sanitize_md_html(f.get('description',''))}\n\n**Remediation:** {sanitize_md_html(f.get('recommended_remediation',''))}\n\n**Priority:** {f.get('severity','Medium')}")
                    issues_parts.append("\n\n".join(fb))
                    print(f"    Filled {len(missing_findings)} missing issues from batch")
            except Exception:
                # Full fallback: render every finding in the batch
                # deterministically rather than losing it.
                fb = []
                for f in batch:
                    fb.append(f"---\n\n## Issue: {f['global_id']} - {sanitize_md_html(f.get('title',''))}\n\n**Labels:** bug, security, priority:{f.get('severity','Medium').lower()}\n\n**Description:**\n\n{sanitize_md_html(f.get('description',''))}\n\n**Remediation:** {sanitize_md_html(f.get('recommended_remediation',''))}\n\n**Priority:** {f.get('severity','Medium')}")
                issues_parts.append("\n\n".join(fb))

        issues_md = "\n\n".join(issues_parts)

        # CODE-FENCE REPAIR. The model sometimes writes a proof-of-concept
        # block's closing ``` without its opening one. Markdown then reads
        # that fence as an OPENING fence, and everything after it -- the
        # Remediation heading, the next finding's table, its code -- renders
        # inside one code block. Run 2026-09-29 lost FINDING-046 through 049
        # to a single missing fence; whole-file fence parity stayed even, so
        # nothing caught it.
        #
        # Two deterministic repairs over the assembled report:
        #   - a fence that opens a block whose content holds markdown
        #     structure (a heading, a table row, a bold field label, a ---
        #     rule) was really a stray closer: fence the preceding paragraph
        #     so the block is opened where the code actually starts;
        #   - a block still open at a finding or section boundary is closed
        #     there.
        def _fence_damaged_findings(md):
            """Findings whose own structure is rendering inside a code block.

            The model sometimes writes a proof-of-concept block's closing ```
            without its opening one. Markdown reads that fence as an OPENING
            fence, so the Remediation heading, the next finding's table and
            everything after render as one code block until the next fence:
            run 2026-09-29 lost FINDING-046 through 049 that way. Whole-file
            fence parity stayed even, so no existing check noticed.

            Detection only. Repair was tried and rejected: inserting a missing
            opening fence, or deleting a stray one, changes parity for every
            block downstream, and on that run's report both turned 7 damaged
            spots into more than 160. A report that names its damaged findings
            can be fixed by hand or re-run; one that has been silently
            rewritten cannot be trusted at all.
            """
            in_block, current, damaged = False, None, []
            for line in md.split("\n"):
                if line.lstrip().startswith("```"):
                    in_block = not in_block
                    continue
                head = re.match(r"^#### (FINDING-\d+)", line)
                if head and not in_block:
                    current = head.group(1)
                if in_block and re.match(r"^(#### FINDING-\d+|\*\*Remediation\*\*|## \d)", line):
                    if current and current not in damaged:
                        damaged.append(current)
            return damaged

        # Quality checks
        print(f"\n=== Quality Checks ===")
        finding_sections = set(re.findall(r'#### FINDING-(\d{3})', consolidated_md))
        print(f"Finding sections: {len(finding_sections)} (expected: {len(all_findings)})")
        # Name them: "95 (expected 96)" on 2026-10-04 left a reader to diff the
        # tables by hand to learn which finding never made it into the body.
        _expected_ids = {f"{i + 1:03d}" for i in range(len(all_findings))}
        _missing_ids = sorted(_expected_ids - finding_sections)
        if _missing_ids:
            print(f"  missing from the report body: "
                  f"{', '.join('FINDING-' + i for i in _missing_ids[:10])}"
                  + (" ..." if len(_missing_ids) > 10 else ""))
        issue_headers = set(re.findall(r'## Issue: (FINDING-\d{3})', issues_md))
        print(f"Issues: {len(issue_headers)} (expected: {len(actionable)})")
        # Scope artifacts: a finding that reports a file as missing from the
        # audit rather than missing from the codebase. The requirement is
        # unverified, not failed, and the path is often invented -- run
        # 2026-09-29 cited "app/admin.py", which does not exist (the module is
        # app/admin/__init__.py), and run 2026-10-04 produced FINDING-037,
        # "TLS enforcement unverifiable", on the same footing. Named here so a
        # reviewer can re-run the section instead of filing a bug against
        # working code.
        _scope_artifacts = []
        for _m in re.finditer(r"^#### (FINDING-\d+):", consolidated_md, re.M):
            _start = _m.end()
            _nxt = consolidated_md.find("#### FINDING-", _start)
            _body = consolidated_md[_start:_nxt if _nxt > 0 else len(consolidated_md)]
            if re.search(r"not (included|provided|present|available) in the (provided )?"
                         r"(source|file)|was not (included|provided)|not in the provided",
                         _body, re.I):
                _scope_artifacts.append(_m.group(1))
        if _scope_artifacts:
            print(f"Scope artifacts: {len(_scope_artifacts)} finding(s) report a file as not "
                  f"provided -- {', '.join(_scope_artifacts[:8])}"
                  + (" ..." if len(_scope_artifacts) > 8 else ""))
            print("  (the file was in the audit but not in that analysis pass; the "
                  "requirement is unverified, not failed)")
        else:
            print("Scope artifacts: none")

        _fence_damaged = _fence_damaged_findings(consolidated_md)
        if _fence_damaged:
            print(f"Code-fence damage: {len(_fence_damaged)} finding(s) render inside a code "
                  f"block -- {', '.join(_fence_damaged[:8])}"
                  + (" ..." if len(_fence_damaged) > 8 else ""))
            print("  (a proof-of-concept block is missing its opening ```; the findings "
                  "after it are unreadable until it is closed)")
        else:
            print("Code-fence damage: none")

        # GUARDRAIL: pipeline-failure surfacing. Sections whose stored
        # report content matched a known failure pattern were extracted
        # as ERROR (not silently as N/A). If any are present, the run is
        # not safe to publish without manual review — the consolidated
        # report will be missing real audit content for those sections,
        # and the silent failure mode this guardrail is closing has in
        # the past produced reports where V10 (OAuth) was entirely empty
        # because every section came through as a stub.
        # Partial coverage: the section was audited, but not all of its files
        # were read. Findings stand; "no findings" does not.
        print(f"Partial-coverage sections: {len(partial_coverage_sections)}")
        if partial_coverage_sections:
            _pcs = sorted(sid for _rk, sid in partial_coverage_sections)
            print(f"  *** {len(_pcs)} section(s) were audited without all of their "
                  f"files; a PASS in these is not a verified pass ***")
            print(f"  {', '.join(_pcs[:20])}"
                  + (f" ... and {len(_pcs) - 20} more" if len(_pcs) > 20 else ""))
            print("  (asvs_bundle lost a HEAVY batch for these -- see the run log "
                  "for which file and why)")
        print(f"Pipeline-failure sections: {len(pipeline_failure_sections)}")
        print(f"Parse-failed sections (no verdict): {len(parse_failed_sections)}"
              + (f" ({', '.join(sorted(set(s for _r, s in parse_failed_sections)))})"
                 if parse_failed_sections else ""))
        _nd = sorted((k for k, v in all_asvs_statuses.items()
                      if (v or {}).get("status") == "Not determined"), key=lambda x: [int(p) for p in x.split(".") if p.isdigit()])
        print(f"Not-determined sections: {len(_nd)}" + (f" ({', '.join(_nd)})" if _nd else ""))
        print(f"Extraction failures: {len(extraction_errors)}"
              + (f" ({', '.join(sorted(extraction_errors))})" if extraction_errors else ""))
        if pipeline_failure_sections:
            print("  *** RUN SHOULD NOT BE PUBLISHED WITHOUT REVIEW ***")
            # Group by marker so the operator sees the failure shape at
            # a glance rather than scrolling through N individual lines.
            by_marker = {}
            for rk, sid, marker in pipeline_failure_sections:
                by_marker.setdefault(marker, []).append((rk, sid))
            for marker, items in sorted(by_marker.items()):
                print(f"  marker={marker!r}: {len(items)} section(s)")
                # Cap displayed list at 20 to avoid log spam on a fully
                # broken run; the count above gives the full picture.
                for rk, sid in items[:20]:
                    print(f"    - {sid}  (from {rk})")
                if len(items) > 20:
                    print(f"    ... and {len(items) - 20} more")

        # Push to GitHub
        print("\n=== Pushing files ===")

        async def push_file(path, content_str, message):
            """Push a single file with retry-on-409 for branch HEAD races.

            GitHub's contents API serializes commits to a branch. When two
            commits race against the same HEAD, the loser gets 409 Conflict
            with "is at X but expected Y". Refetching the SHA and retrying
            handles this. We use exponential backoff with jitter to spread
            out retry attempts.
            """
            import random
            max_attempts = 5
            last_resp = None
            for attempt in range(max_attempts):
                existing_sha = None
                check = await http_client.get(f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path}", headers=headers, params={"ref": default_branch})
                if check.status_code == 200:
                    existing_sha = check.json().get("sha")
                payload = {"message": message, "content": base64.b64encode(content_str.encode("utf-8")).decode("ascii"), "branch": default_branch}
                if existing_sha:
                    payload["sha"] = existing_sha
                resp = await http_client.put(f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path}", headers=headers, json=payload)
                last_resp = resp
                if resp.status_code in (200, 201):
                    print(f"  OK: {path}")
                    return True
                is_conflict = resp.status_code == 409 or (
                    resp.status_code == 422 and "does not match" in (resp.text or "")
                )
                if not is_conflict:
                    break
                if attempt < max_attempts - 1:
                    await asyncio.sleep(0.2 * (2 ** attempt) + random.uniform(0, 0.2))

            # Fell through retries OR hit a non-retryable error.
            resp = last_resp
            try:
                body = resp.json()
                err = body.get("message", "no message")
                if "errors" in body:
                    err += f" — {body['errors']}"
            except Exception:
                err = resp.text[:200]
            print(f"  ERROR: {path}  ({resp.status_code}): {err}")
            return False

        # Serialize the two pushes — pushing them in parallel via asyncio.gather
        # was causing one to lose to the other on the branch HEAD race. The
        # inner retry handles this in most cases, but serializing them here
        # eliminates the race for these two specifically (and barely costs
        # anything since it's only two files).
        # Append source identifier to commit messages so each commit is
        # traceable back to the audited repo + path + commit hash.
        # ============================================================
        # CVSS++ annotations (increment one: no model calls)
        # ============================================================
        # Every finding here is a model's assertion that no human has
        # checked, and until now nothing in the output said so: the nine
        # false positives the project found in the 2026-09-30 run all
        # carried a severity and nothing a reader could filter on.
        #
        # This writes the annotation layer from "CVSS, and what comes after
        # it" for every finding, deterministically. No CVSS vector is
        # emitted: most ASVS findings are control gaps rather than
        # vulnerabilities, and forcing a vector onto "the SSH validation
        # rules are not documented" produces a fake number. Vectors come in
        # a later increment, for the subset that are genuine vulnerabilities.
        #
        # CNF is DERIVED, never self-reported. The model that wrote a
        # finding is not a witness to its own reliability -- the relevance
        # filter has emitted "confidence: high" on a drop that was plainly
        # wrong -- so confidence comes from facts about how the finding was
        # produced, which the pipeline knows and the model does not.
        from datetime import datetime as _dtm, timezone as _tz

        def _annotate(findings, scope_artifacts, fence_damaged):
            _today = _dtm.now(_tz.utc).date().isoformat()
            _dep = (os.environ.get("ASVS_SCORE_DEPLOYMENT") or "default").strip() or "default"
            _ttl = (os.environ.get("ASVS_SCORE_TTL") or "P180D").strip() or "P180D"
            _sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            rows = []
            for f in findings:
                fid = f.get("global_id") or ""
                sev = str(f.get("severity") or "").strip().lower()
                sections = [str(x) for x in (f.get("asvs_sections") or []) if x]
                levels = []
                for lv in (f.get("asvs_levels") or []):
                    m = re.search(r"[123]", str(lv))
                    if m:
                        levels.append(int(m.group()))
                sources = {str(x) for x in (f.get("source_reports") or []) if x}

                # Confidence, from the pipeline's own evidence.
                why = []
                cnf = "M"
                if fid in scope_artifacts:
                    cnf, _ = "L", why.append("reports a file as not provided to the analysis")
                elif fid in fence_damaged:
                    cnf, _ = "L", why.append("finding section did not render cleanly")
                elif len(sources) >= 2:
                    cnf, _ = "H", why.append(f"corroborated across {len(sources)} section reports")
                else:
                    why.append("single section report, unverified")

                # Decision. Nothing unverified reaches Act; nothing a model
                # asserted alone reaches a maintainer's urgent queue.
                rank = _sev_rank.get(sev, 1)
                if cnf == "L":
                    dec = "Track"
                elif cnf == "M":
                    dec = "Track*"
                else:
                    dec = "Attend" if rank >= 3 else "Track*"

                rows.append({
                    "id": fid,
                    "severity": f.get("severity") or "",
                    "req": sections,
                    "lvl": min(levels) if levels else None,   # the easiest level it breaks
                    "status": "partial" if "partial" in sev else "absent",
                    "annotations": (f"PRV:L/VFY:U/CNF:{cnf}/DEP:{_dep}/DEC:{dec}"
                                    f"/PIV:STATUS/ASOF:{_today}/TTL:{_ttl}"),
                    "cnf": cnf, "dec": dec, "why": "; ".join(why),
                })
            return rows

        _ann = _annotate(all_findings, set(_scope_artifacts), set(_fence_damaged))
        _dec_counts = {}
        for r in _ann:
            _dec_counts[r["dec"]] = _dec_counts.get(r["dec"], 0) + 1
        print("Decisions: " + ", ".join(f"{k} {v}" for k, v in sorted(_dec_counts.items()))
              + "  (PRV:L/VFY:U on every finding: model-generated, unverified)")

        _ann_lines = [
            "# CVSS++ annotations", "",
            f"Assessment date: {_dtm.now(_tz.utc).date().isoformat()}  ",
            f"Findings: {len(_ann)}  ",
            "",
            "Every finding below was produced by a language model and verified by "
            "nobody: `PRV:L` (provenance: language model), `VFY:U` (verification: "
            "unverified). Confidence (`CNF`) is derived from how the finding was "
            "produced, not from the model's opinion of it. `DEC` is the SSVC-style "
            "outcome; nothing unverified reaches `Act`.",
            "",
            "No CVSS vector is emitted. Most findings here are control gaps rather "
            "than vulnerabilities, and a vector on a control gap is a fake number.",
            "",
            "| Finding | Severity | ASVS | Level | DEC | CNF | Why that confidence |",
            "|---|---|---|---:|---|---|---|",
        ]
        for r in _ann:
            _ann_lines.append(
                f"| {r['id']} | {r['severity']} | {', '.join(r['req'][:4]) or '-'}"
                + (" ..." if len(r['req']) > 4 else "")
                + f" | {r['lvl'] if r['lvl'] else '-'} | {r['dec']} | {r['cnf']} "
                f"| {r['why']} |")
        _ann_lines += ["", "## Records", ""]
        for r in _ann:
            _ann_lines += [
                f"### {r['id']}", "",
                "```",
                f"ASVS:{ASVS_SPEC_VERSION}/REQ:{','.join(r['req']) or '-'}"
                f"/LVL:{r['lvl'] or '-'}"
                f"/STATUS:{r['status']}",
                f"CVSS++:1.0/{r['annotations']}",
                "```", "",
            ]
        annotations_md = "\n".join(_ann_lines) + "\n"

        _src_suffix = f" [source: {source_id}]" if source_id else ""
        await push_file(f"{output_directory}/{consolidated_filename}", consolidated_md, f"Add consolidated audit report ({level}){_src_suffix}")
        await push_file(f"{output_directory}/{issues_filename}", issues_md, f"Add security issues ({level}){_src_suffix}")
        await push_file(f"{output_directory}/_cvss_annotations.md", annotations_md,
                        f"Add CVSS++ annotations ({level}){_src_suffix}")

        # Mirror final outputs into the consolidation namespace so
        # downstream steps (the orchestrator's redactor) can read them
        # without round-tripping through GitHub. The GitHub contents API
        # is eventually consistent: reading consolidated.md or issues.md
        # back immediately after pushing them 404s reliably enough that
        # it broke the redactor's issues.md fetch on the May 19 run.
        # The namespace is strongly consistent. Keys are prefixed with
        # "final:" so they're trivial to distinguish from the intermediate
        # consolidation state that already lives in this namespace.
        try:
            consolidation_ns.set("final:consolidated.md", consolidated_md)
            consolidation_ns.set("final:issues.md", issues_md)
            # asvs_propose_patches re-links all three and lowers CNF on the
            # findings it disputes, so it needs the annotations as well.
            consolidation_ns.set("final:_cvss_annotations.md", annotations_md)
            print(f"  Mirrored final outputs to namespace consolidation:{owner}/{repo}/{dirs_key}", flush=True)
        except Exception as _mirror_e:
            # Don't fail consolidation if the namespace write fails — the
            # GitHub copy is still the source of truth. Just warn loudly
            # so the redactor's eventual failure has a breadcrumb.
            print(f"  WARNING: namespace mirror of final outputs FAILED: "
                  f"{type(_mirror_e).__name__}: {_mirror_e}", flush=True)

        print(f"\n=== Done ===")
        print(f"Total findings: {len(all_findings)}, Actionable issues: {len(actionable)}")

        return {
            "outputText": f"Consolidated report and issues pushed.\n"
                          f"Repository: {owner}/{repo}\n"
                          f"Level: {level}\n"
                          f"Findings: {len(all_findings)}\n"
                          f"Files: {output_directory}/{consolidated_filename}, {output_directory}/{issues_filename}"
        }
    except Exception as e:
        # Top-level catch: any unhandled exception in run() body. Without
        # this, errors bubble up to Governor which often stringifies httpx
        # errors to empty strings, making diagnosis impossible. Log the
        # type and full traceback so the orchestrator's log shows what
        # happened, and return a structured Error: outputText so the
        # orchestrator can distinguish failure from success. Defined
        # INSIDE run() rather than as a module-level wrapper because
        # Governor's exec namespace doesn't reliably preserve module-
        # level bindings at call time.
        import traceback as _tb
        err_type = type(e).__name__
        err_msg = str(e) or "(no message)"
        tb_str = _tb.format_exc()
        print(f"\n!!! asvs_consolidate FATAL: {err_type}: {err_msg}", flush=True)
        print(f"Traceback:\n{tb_str}", flush=True)
        return {
            "outputText": f"Error: asvs_consolidate raised {err_type}: {err_msg}\n\n{tb_str}"
        }
    finally:
        try:
            await http_client.aclose()
        except Exception:
            pass