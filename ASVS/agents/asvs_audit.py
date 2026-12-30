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

# asvs_audit
#
# Audits a single ASVS requirement against a file scope. The original agent
# with optimizations applied. Bundling (T4) lives in a SEPARATE NEW agent:
# `asvs_bundle`, which the orchestrator calls when a discovery pass has
# multiple sections sharing the same files.
#
# Optimizations applied here (cross-ref optimization-plan.md):
#   T2 — heavy_semaphore raised from 2 to 4 (env-overridable)
#   T5 — inventory cache keyed by file-set hash, not by ASVS section
#         (inventory has no ASVS-specific content; was wastefully recomputed)
#   T7 — skip Step 6 formatting for sections with zero findings
#   T8 — single-pass consolidation when ≤4 batch results (no multi-round loop)
#   T9 — Step 2 (relevance) uses Haiku 4.5 instead of Sonnet
#
# Same I/O contract as the original `run_asvs_security_audit` (now renamed
# to `asvs_audit`) — drop-in replacement for single-section calls.

from agent_factory.remote_mcp_client import RemoteMCPClient
from services.llm_service import call_llm
import httpx

async def run(input_dict, tools):
    mcpc = { url : RemoteMCPClient(remote_url = url) for url in tools.keys() }
    http_client = httpx.AsyncClient()
    try:
        def _short_asvs_summary(desc, max_chars=300):
            """Extract a clean one-line summary from the multi-line ASVS context.

            The asvs_description string is built by joining several labeled lines
            (`Description:`, `Level:`, `Section:`, `Section Description:`). For the
            Executive Summary we only want the `Description:` line, truncated at a
            word boundary so we don't end mid-word.
            """
            if not desc:
                return ""
            for line in str(desc).split("\n"):
                if line.startswith("Description: "):
                    text = line[len("Description: "):].strip()
                    if len(text) <= max_chars:
                        return text
                    cutoff = text.rfind(" ", 0, max_chars)
                    if cutoff < 0:
                        cutoff = max_chars
                    return text[:cutoff].rstrip(",.;:") + "\u2026"
            # Fallback: first non-blank line
            for line in str(desc).split("\n"):
                line = line.strip()
                if line:
                    if len(line) <= max_chars:
                        return line
                    cutoff = line.rfind(" ", 0, max_chars)
                    if cutoff < 0:
                        cutoff = max_chars
                    return line[:cutoff].rstrip(",.;:") + "\u2026"
            return ""

        def _count_findings(content):
            """Count findings by severity in a report body.

            Strategy: Finding ID format is the strongest, most consistent signal
            across model outputs (`ASVS-{section}-{SEV}-NNN`). We extract those
            and classify by severity token. Falls back to severity headings or
            inline `**Severity**:` lines if no IDs are present.

            Handles all observed formats:
              - `#### MEDIUM` / `### [HIGH]` / `## Critical` (any heading depth)
              - `**Finding ID:** ASVS-221-MED-001` (CRIT/CRITICAL, MED/MEDIUM)
              - `**Severity:** Medium` / `**Severity**: High`
            """
            import re
            counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

            # Primary: count Finding IDs and classify each by its severity token
            finding_ids = re.findall(
                r'ASVS-\d+-(CRIT(?:ICAL)?|HIGH|MED(?:IUM)?|LOW)-\d+',
                content, re.IGNORECASE,
            )
            for sev_token in finding_ids:
                token_upper = sev_token.upper()
                if token_upper.startswith("CRIT"):
                    counts["Critical"] += 1
                elif token_upper == "HIGH":
                    counts["High"] += 1
                elif token_upper.startswith("MED"):
                    counts["Medium"] += 1
                elif token_upper == "LOW":
                    counts["Low"] += 1

            if sum(counts.values()) > 0:
                return counts

            # Fallback 1: severity headings at any heading depth, with or without brackets
            for sev_name, key in [("critical", "Critical"), ("high", "High"),
                                   ("medium", "Medium"), ("low", "Low")]:
                pattern = rf'(?im)^#{{1,6}}\s*\[?\s*{sev_name}\s*\]?\s*$'
                counts[key] += len(re.findall(pattern, content))

            if sum(counts.values()) > 0:
                return counts

            # Fallback 2: inline **Severity**: X lines
            counts["Critical"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*Critical', content, re.IGNORECASE))
            counts["High"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*High', content, re.IGNORECASE))
            counts["Medium"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*Medium', content, re.IGNORECASE))
            counts["Low"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*Low', content, re.IGNORECASE))
            return counts

        async def _single_pass_consolidate(results, asvs, asvs_description, tier_name):
            """T8: One Sonnet call merges ≤4 batch results — no multi-round loop."""
            prompt = f"""You are consolidating multiple security audit batch results into a single unified analysis.

ASVS Requirement: {asvs}
{asvs_description}

## Consolidation Rules:
1. DEDUPLICATE — Merge findings describing the same vulnerability
2. CHECK CONTRADICTIONS — If something appears as a positive pattern in ANY batch, remove from findings
3. VERIFY DATA ORIGINS — Remove findings where source is database/config without user injection path
4. CONSISTENT SEVERITY — Ensure similar issues have same severity
5. REMOVE OUT-OF-SCOPE — Exclude test files, dev scripts
6. PRESERVE SPECIFICS — Keep all exact code references, line numbers, and technical details

Consolidate these analysis results into a single comprehensive security audit report.
Preserve all specific findings with their exact code references, but merge duplicates.

BATCH RESULTS TO CONSOLIDATE:
        """ + "\n---\n".join(results)

            messages = [{"role": "user", "content": prompt}]
            # Sonnet 4.6 allows up to 64K output (vs 4.5's 32K). Consolidation
            # is output-heavy (it re-emits merged findings), so raise the cap
            # to 48000 — generous headroom without crowding the 64000 ceiling.
            #
            # THINKING OFF BY DEFAULT, matching asvs_bundle. This call is a
            # mechanical merge -- deduplicate, drop contradicted findings,
            # keep references -- and reasoning is charged against the same
            # output budget as the answer, so it comes straight out of the
            # end of the report.
            #
            # Measured in asvs_bundle on the 2026-11-10 runs: 24 of 116
            # consolidations hit finish_reason=length, the worst spending
            # 18,266 of 64,491 output chars on reasoning (28%), another
            # 22,001 of 64,622 (34%). This agent runs the same two functions
            # against the same ASVS_AUDIT_CONSOLIDATION* budgets.
            #
            # Truncation is QUIETER here than in asvs_bundle. That agent
            # splits one analysis into per-section reports, so a cut-off
            # consolidation loses the trailing sections' headings and the
            # splitter reports SECTION PARSE FAILED. This agent audits a
            # single requirement: there is no split and no parse failure, so
            # a truncated consolidation just ends the report early with
            # nothing to announce it.
            #
            # ASVS_AUDIT_CONSOLIDATION_REASONING=<effort> turns it back on,
            # the same variable asvs_bundle reads. Read straight from the
            # environment so it stays optional and never joins _missing.
            _cons_reasoning = (os.environ.get(
                "ASVS_AUDIT_CONSOLIDATION_REASONING") or "").strip() or None
            cfg = tier(tier_name, max_tokens=CONSOLIDATION_MAX_TOKENS,
                       timeout=CONSOLIDATION_TIMEOUT,
                       reasoning_effort=_cons_reasoning)
            try:
                resp, _ = await call_llm(
                    provider=cfg["provider"], model=cfg["model"],
                    messages=messages, parameters=cfg["params"],
                    timeout=cfg["timeout"], **_stream_kw(cfg))
                return resp
            except Exception as e:
                # call_llm has exhausted central retries. Fall back to
                # raw-joining rather than losing the batch results.
                print(f"    Single-pass consolidation failed, joining raw: {e}", flush=True)
                return "\n\n---\n\n".join(results)

        async def _multi_round_consolidate(results, asvs, asvs_description, tier_name, context_window):
            """Original multi-round behavior; only kicks in for >4 batch results."""
            template = f"""You are consolidating multiple security audit batch results into a single unified analysis.

ASVS Requirement: {asvs}
{asvs_description}

## Consolidation Rules:
1. DEDUPLICATE - Merge findings describing the same vulnerability
2. CHECK CONTRADICTIONS - If something appears as a positive pattern in ANY batch, remove from findings
3. VERIFY DATA ORIGINS - Remove findings where source is database/config without user injection path
4. CONSISTENT SEVERITY - Ensure similar issues have same severity
5. REMOVE OUT-OF-SCOPE - Exclude test files, dev scripts
6. VERIFY COMPLETENESS - For each vulnerability, confirm related functions were checked

BATCH RESULTS TO CONSOLIDATE:
        """
            # Sonnet 4.6 allows 64K output; raise from 16384 so each
            # consolidation round can emit more merged content per pass and
            # need fewer rounds. Kept under the 64000 ceiling.
            # Thinking off here too, for the reason above. max_cons_content
            # below bounds a round's INPUT; nothing bounds its output, so a
            # round truncates exactly as a single pass does.
            _cons2_reasoning = (os.environ.get(
                "ASVS_AUDIT_CONSOLIDATION_REASONING") or "").strip() or None
            cfg = tier(tier_name, max_tokens=CONSOLIDATION2_MAX_TOKENS,
                       timeout=CONSOLIDATION2_TIMEOUT,
                       reasoning_effort=_cons2_reasoning)
            template_tokens = est_tokens(template, cfg["provider"], cfg["model"])
            _cons_budget = input_budget(cfg, CONSOLIDATION2_MAX_TOKENS)
            _cons_limit = int(context_window * 0.40)
            if _cons_budget:
                # A round's answer is about as long as its input, so the budget
                # only ever lowers this, never raises it.
                _cons_limit = min(_cons_limit, int(_cons_budget * 0.85))
            max_cons_content = _cons_limit - template_tokens

            consolidation_round = 0
            MAX_ROUNDS = 5
            batch_results = list(results)

            while len(batch_results) > 1:
                consolidation_round += 1
                prev_count = len(batch_results)
                next_level = []
                group = []
                group_tokens = 0

                for result in batch_results:
                    # cfg's tier, as template_tokens above uses. This read the
                    # bare names provider/model -- left over from before tiers --
                    # and raised NameError on every consolidation with >4
                    # batch results (run e3b9e84: bundles 9.1.1 and 9.2.1).
                    result_tokens = est_tokens(result, cfg["provider"], cfg["model"])
                    if group and (group_tokens + result_tokens) > max_cons_content:
                        merged = await _try_consolidate(template, group, cfg)
                        if merged is None:
                            next_level.extend(group)
                        else:
                            next_level.append(merged)
                        group = []
                        group_tokens = 0
                    group.append(result)
                    group_tokens += result_tokens

                if group:
                    if len(group) == 1 and not next_level:
                        next_level.append(group[0])
                    else:
                        merged = await _try_consolidate(template, group, cfg)
                        if merged is None:
                            next_level.extend(group)
                        else:
                            next_level.append(merged)

                print(f"    Round {consolidation_round}: {prev_count} -> {len(next_level)}", flush=True)
                batch_results = next_level

                if len(batch_results) >= prev_count:
                    print(f"    No progress, stopping", flush=True)
                    break
                if consolidation_round >= MAX_ROUNDS:
                    print(f"    Max rounds reached", flush=True)
                    break

            return "\n\n---\n\n".join(batch_results)

        async def _try_consolidate(template, group, cfg):
            # template is reused for every group in every round; only the
            # batch results vary. cache_prefix, not inlined (see relevance).
            try:
                resp, _ = await call_llm(
                    provider=cfg["provider"], model=cfg["model"],
                    messages=[{"role": "user", "content": "\n---\n".join(group)}],
                    parameters=cfg["params"], timeout=cfg["timeout"],
                    cache_prefix=template, **_stream_kw(cfg))
                return resp
            except Exception:
                # Returning None signals caller to fall back to raw-join.
                return None

        def _zero_findings_template(asvs, asvs_description, repo_name, audit_date,
                                    n_relevant, n_total, skipped, file_list):
            """T7: Skip Sonnet format call when no findings present."""
            return f"""# Security Audit Report: ASVS {asvs}

## Executive Summary

| Field | Value |
|-------|-------|
| **Repository** | {repo_name} |
| **Audit Date** | {audit_date} |
| **Auditor** | Tooling Agents |
| **ASVS Requirement** | ASVS {asvs} |
| **Files Analyzed** | {n_relevant} relevant / {n_total} total |
| **Files Skipped** | {skipped} |

**Requirement description:** {_short_asvs_summary(asvs_description)}

### Findings Overview

| Severity | Count |
|----------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 0 |
| 🟡 Medium | 0 |
| 🟢 Low | 0 |

## Result

No findings detected for ASVS requirement {asvs} within the audited file scope.

This means one of the following:
- The codebase implements appropriate controls for this requirement
- The requirement is not applicable to this codebase or file scope
- The relevant code is not present in the analyzed file set

## Appendix: Files Analyzed

<details>
<summary>Click to expand ({n_relevant} files)</summary>

{file_list}

</details>
        """

        def _fallback_header(asvs, asvs_description, repo_name, audit_date,
                             n_relevant, n_total, skipped, n_batches, findings_count):
            return f"""# Security Audit Report

## Executive Summary

| Field | Value |
|-------|-------|
| **Repository** | {repo_name} |
| **Audit Date** | {audit_date} |
| **Auditor** | Tooling Agents |
| **ASVS Requirement** | ASVS {asvs} |
| **Files Analyzed** | {n_relevant} relevant / {n_total} total |
| **Files Skipped** | {skipped} |
| **Analysis Batches** | {n_batches} |

**Requirement description:** {_short_asvs_summary(asvs_description)}

### Findings Overview

| Severity | Count |
|----------|-------|
| 🔴 Critical | {findings_count['Critical']} |
| 🟠 High | {findings_count['High']} |
| 🟡 Medium | {findings_count['Medium']} |
| 🟢 Low | {findings_count['Low']} |

---

        """

        def _fallback_appendix(n_relevant, file_list):
            return f"""

---

## Appendix: Files Analyzed

<details>
<summary>Click to expand ({n_relevant} files)</summary>

{file_list}

</details>
        """


        import os
        import json
        import re
        import fnmatch
        import hashlib
        import random
        from datetime import date
        audit_date = date.today().strftime("%b %d, %Y")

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

        # =============================================================
        # Parse input (same logic as original)
        # =============================================================
        input_text = input_dict.get("inputText", "")
        params = {}
        if input_text.strip().startswith('{'):
            try:
                params = json.loads(input_text)
            except json.JSONDecodeError:
                pass

        if not params.get('namespace') and not params.get('namespaces'):
            match = re.search(r'(?:namespaces?|ns)[:\s]+([^\n]+?)(?:\s+asvs|$)', input_text, re.IGNORECASE)
            if match:
                raw = match.group(1).strip()
                if ',' in raw:
                    params['namespaces'] = [n.strip() for n in raw.split(',')]
                else:
                    params['namespace'] = raw
            else:
                match = re.search(r'(?:namespace|ns)[:\s]+([^\s,]+)', input_text, re.IGNORECASE)
                if match:
                    params['namespace'] = match.group(1)

        if not params.get('asvs') and not params.get('asvs_section'):
            match = re.search(r'(?:asvs[-_]?section|asvs)[:\s]+(\d+(?:\.\d+)*)', input_text, re.IGNORECASE)
            if match:
                params['asvs'] = match.group(1)

        namespaces = params.get('namespaces') or ([params.get('namespace')] if params.get('namespace') else [])
        asvs = params.get('asvs') or params.get('asvs_section', '')

        # If a list was passed by mistake, redirect to the bundle agent's contract
        if params.get('asvs_sections') and len(params.get('asvs_sections', [])) > 1:
            return {"outputText": (
                "Error: This agent handles single-section audits only. "
                "For multiple sections sharing a file scope, call "
                "`asvs_bundle` instead with `asvs_sections: [...]`."
            )}

        include_files = params.get('includeFiles', [])
        severity_threshold = params.get('severityThreshold', '')
        domain_context = params.get('domainContext', '')
        false_positive_guidance = params.get('falsePositiveGuidance', [])
        # Security posture (parallel to audit guidance, SEPARATE): pre-synthesized
        # project security profile from Step 1.5. CONTEXT to focus analysis and
        # frame findings -- NOT authorization to skip. Injected into the prompt below.
        _sp_ns_in = (params.get('security_profile_namespaces')
                     or params.get('security_profile_namespace') or '').strip()
        security_posture_text = ""
        if _sp_ns_in:
            try:
                _sp_ns = data_store.use_namespace(_sp_ns_in)
                _pp = _sp_ns.get('profile.md')
                if _pp and isinstance(_pp, str) and len(_pp) > 100:
                    security_posture_text = _pp
                    print(f"[audit] loaded PROJECT SECURITY POSTURE from {_sp_ns_in} "
                          f"({len(_pp)} chars)", flush=True)
            except Exception as _e:
                print(f"[audit] could not load security posture ({_e}); continuing", flush=True)

        if not namespaces:
            all_ns = data_store.list_namespaces()
            file_ns = [ns for ns in all_ns if ns.startswith("files:")]
            if file_ns:
                namespaces = file_ns

        if not namespaces:
            return {"outputText": f"Error: No namespaces provided or found. Available: {data_store.list_namespaces()}"}

        if not asvs:
            return {"outputText": "Error: No ASVS requirement specified. Provide `asvs` parameter (e.g., asvs: 5.3.2)"}

        repo_name = "unknown"
        for ns in namespaces:
            if ns.startswith("files:"):
                repo_name = ns.replace("files:", "")
                break

        print(f"Namespaces: {namespaces}", flush=True)
        print(f"ASVS: {asvs}", flush=True)
        if include_files:
            print(f"File scope: {len(include_files)} patterns", flush=True)
        if severity_threshold:
            print(f"Severity threshold: {severity_threshold}", flush=True)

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

        AGENT_NAME = "asvs_audit"
        _resolved, _extras = _load_tiers(
            ("HEAVY", "MEDIUM", "LIGHT"),
            ("ASVS_AUDIT_CONSOLIDATION_MAX_TOKENS",
             "ASVS_AUDIT_CONSOLIDATION_TIMEOUT",
             "ASVS_AUDIT_CONSOLIDATION2_MAX_TOKENS",
             "ASVS_AUDIT_CONSOLIDATION2_TIMEOUT",
             "ASVS_AUDIT_INVENTORY_TIMEOUT",
             "ASVS_AUDIT_UTILITY_TIMEOUT",
             "ASVS_AUDIT_SYNTHESIS_TIER"),
        )
        tier = _make_tier(_resolved)

        # Named per-call-site overrides.
        CONSOLIDATION_MAX_TOKENS = int(_extras["ASVS_AUDIT_CONSOLIDATION_MAX_TOKENS"])
        CONSOLIDATION_TIMEOUT = int(_extras["ASVS_AUDIT_CONSOLIDATION_TIMEOUT"])
        CONSOLIDATION2_MAX_TOKENS = int(_extras["ASVS_AUDIT_CONSOLIDATION2_MAX_TOKENS"])
        CONSOLIDATION2_TIMEOUT = int(_extras["ASVS_AUDIT_CONSOLIDATION2_TIMEOUT"])
        INVENTORY_TIMEOUT = int(_extras["ASVS_AUDIT_INVENTORY_TIMEOUT"])
        UTILITY_TIMEOUT = int(_extras["ASVS_AUDIT_UTILITY_TIMEOUT"])

        # Which tier writes the final finding text. Consolidation (merging the
        # per-batch analyses) and formatting (producing the report) are where
        # the deep analysis gets turned into prose. When MEDIUM is a weaker
        # self-hosted model, running these on MEDIUM compresses the HEAVY-tier
        # analysis into terse findings that lose the data-flow traces, code
        # citations, and severity rationale (observed Gemma vs Sonnet,
        # 2026-07-27). Default to HEAVY so synthesis keeps the analysis model's
        # depth; set ASVS_AUDIT_SYNTHESIS_TIER=MEDIUM to route it back to the
        # cheap tier if throughput matters more than write-up depth.
        SYNTHESIS_TIER = (_extras["ASVS_AUDIT_SYNTHESIS_TIER"] or "HEAVY").strip().upper()
        if SYNTHESIS_TIER not in ("HEAVY", "MEDIUM", "LIGHT"):
            raise ValueError(
                f"ASVS_AUDIT_SYNTHESIS_TIER must be HEAVY, MEDIUM or LIGHT "
                f"(got {SYNTHESIS_TIER!r})"
            )

        # Tier handles. MEDIUM was "SONNET" (inventory/consolidation/format),
        # LIGHT was "HAIKU" (relevance scoring), HEAVY was "OPUS" (deep
        # analysis). Those names were dead once all three pointed at
        # the same model -- so the tier name is now the only distinction.
        MEDIUM = tier("MEDIUM")
        # The inventory is structured extraction -- list what is in each file --
        # not judgment, and it is the one MEDIUM job that runs dozens of calls
        # at once: on run 2026-09-29 a wave of ~36 met a server with 16 slots,
        # so 20 requests earned nothing but clock and timed out. Thinking tokens
        # are most of what these calls generate, so shortening them frees slots
        # sooner. Optional and defaulting to the tier's own setting, because
        # MEDIUM's other work IS judgment -- discover's scoping, this agent's
        # per-bundle file selection, consolidate's merge -- and a global
        # ASVS_MEDIUM_REASONING=low would quietly degrade all of it.
        #   ASVS_AUDIT_INVENTORY_REASONING = low | medium | high | none
        LIGHT = tier("LIGHT")
        HEAVY = tier("HEAVY")

        # Which tier runs the inventory. It is extraction, not judgment, and on
        # the two concurrent L1 scans of 2026-09-30 it was ~6.2M prompt and
        # ~1.3M generated tokens of MEDIUM's audit-phase load while the LIGHT
        # box did nothing at all: three GPUs, two used. Benchmarked at
        # concurrency 12 the 8B sustains ~187 generated tok/s against Gemma's
        # ~188, so moving the inventory there roughly doubles usable extraction
        # capacity and frees Gemma for file selection and triage.
        #
        #   ASVS_AUDIT_INVENTORY_TIER = LIGHT | MEDIUM | HEAVY   (default MEDIUM)
        #
        # The tier brings its own model, context window, concurrency and
        # max_tokens. LIGHT's max_tokens is smaller, so raise
        # ASVS_LIGHT_MAX_TOKENS if inventory answers come back cut short, and
        # the 8B showed preemptions above concurrency 8, so keep its
        # concurrency modest.
        _inv_tier_name = (os.environ.get("ASVS_AUDIT_INVENTORY_TIER") or "MEDIUM").strip().upper()
        if _inv_tier_name not in ("HEAVY", "MEDIUM", "LIGHT"):
            print(f"  ASVS_AUDIT_INVENTORY_TIER must be HEAVY, MEDIUM or LIGHT "
                  f"(got {_inv_tier_name!r}); using MEDIUM", flush=True)
            _inv_tier_name = "MEDIUM"
        INV = {"HEAVY": HEAVY, "MEDIUM": MEDIUM, "LIGHT": LIGHT}[_inv_tier_name]
        INVENTORY_CONTEXT = get_context_window(INV["provider"], INV["model"])
        inventory_semaphore = asyncio.Semaphore(INV["concurrency"])
        if _inv_tier_name != "MEDIUM":
            print(f"  Inventory tier: {_inv_tier_name} ({INV['provider']}/{INV['model']}, "
                  f"context {INVENTORY_CONTEXT:,}, concurrency {INV['concurrency']})", flush=True)

        INVENTORY_PARAMS = dict(INV["params"] or {})
        _inv_reasoning = (os.environ.get("ASVS_AUDIT_INVENTORY_REASONING") or "").strip()
        if _inv_reasoning:
            if _inv_reasoning.lower() in ("none", "omit", "off", ""):
                INVENTORY_PARAMS.pop("reasoning_effort", None)
            else:
                INVENTORY_PARAMS["reasoning_effort"] = _inv_reasoning.lower()
            print(f"  Inventory reasoning: {_inv_reasoning.lower()} "
                  f"(tier default {(INV['params'] or {}).get('reasoning_effort', 'omitted')})",
                  flush=True)

        # Resolve the synthesis tier handle (consolidation + formatting) from
        # ASVS_AUDIT_SYNTHESIS_TIER. Defaults to HEAVY so the final finding
        # text keeps the analysis model's depth rather than being compressed by
        # a weaker MEDIUM model.
        SYNTHESIS = {"HEAVY": HEAVY, "MEDIUM": MEDIUM, "LIGHT": LIGHT}[SYNTHESIS_TIER]

        LIGHT_CONTEXT = get_context_window(LIGHT["provider"], LIGHT["model"])
        HEAVY_CONTEXT = get_context_window(HEAVY["provider"], HEAVY["model"])
        SYNTHESIS_CONTEXT = get_context_window(SYNTHESIS["provider"], SYNTHESIS["model"])
        # Ask for every tier's budget up front, so token estimates are on the
        # same footing (no 1.05 factor on budgeted providers) from the start.
        for _t in (LIGHT, MEDIUM, HEAVY, INV, SYNTHESIS):
            input_budget(_t)
        if _BUDGETED_PROVIDERS:
            print(f"  Platform input budgets in use for: {', '.join(sorted(_BUDGETED_PROVIDERS))}",
                  flush=True)

        heavy_semaphore = asyncio.Semaphore(HEAVY["concurrency"])
        light_semaphore = asyncio.Semaphore(LIGHT["concurrency"])

        cache_key_prefix = f"asvs-{asvs}-{'-'.join(namespaces)}"
        relevance_cache_ns = data_store.use_namespace(f"audit-cache:relevance:{cache_key_prefix}")
        analysis_cache_ns = data_store.use_namespace(f"audit-cache:analysis:{cache_key_prefix}")

        # =============================================================
        # Step 0: Load ASVS requirement context
        # =============================================================
        print("\n=== Step 0: Loading ASVS requirement context ===", flush=True)
        asvs_description = ""
        try:
            asvs_ns = data_store.use_namespace("asvs")
            req = asvs_ns.get(f"asvs:requirements:{asvs}")
            if req:
                parts = [f"ASVS Requirement {asvs}"]
                if req.get("req_description"):
                    parts.append(f"Description: {req['req_description']}")
                if req.get("level"):
                    parts.append(f"Level: {req['level']}")
                sec_id = req.get("section_id", "")
                if sec_id:
                    sec = asvs_ns.get(f"asvs:sections:{sec_id}")
                    if sec:
                        parts.append(f"Section: {sec.get('section_name', '')}")
                        if sec.get("description"):
                            parts.append(f"Section Description: {sec['description']}")
                asvs_description = "\n".join(parts)
            else:
                asvs_description = f"ASVS Requirement {asvs}"
        except Exception as e:
            print(f"  WARNING: Could not load ASVS requirement: {e}", flush=True)
            asvs_description = f"ASVS Requirement {asvs}"

        # =============================================================
        # Step 1: Read & filter files
        # =============================================================
        print("\n=== Step 1: Reading files from data store ===", flush=True)

        # See asvs_bundle.py for the full rationale. Same two-tier
        # supplemental model:
        #   audit_guidance:* namespaces → guidance_keys (authoritative,
        #     rendered as a guidance section, removed from source scope)
        #   other supplemental namespaces → supplemental_keys only
        #     (filter-exempt, rendered as source code in the prompt)
        # Both sets bypass include_files / SKIP / relevance filters.
        all_files = {}
        supplemental_keys = set()
        guidance_keys = set()
        primary_file_count = 0
        for idx, ns in enumerate(namespaces):
            is_primary = (idx == 0)
            is_guidance = (not is_primary) and ns.startswith("audit_guidance:")
            ns_store = data_store.use_namespace(ns)
            keys = ns_store.list_keys()
            if is_primary and include_files:
                pre_filter_count = len(keys)
                filtered_keys = [k for k in keys if any(
                    fnmatch.fnmatch(k, pattern) for pattern in include_files
                )]
                if not filtered_keys and pre_filter_count > 0:
                    # Discovery emitted include_files patterns that match
                    # zero keys in this namespace. Causes: hallucinated
                    # paths from Sonnet, wrong path prefix, fnmatch's
                    # `**` quirk, or repo-layout drift since discovery
                    # last ran. Fall back to the unfiltered key list
                    # rather than aborting with "No files found" and
                    # producing an empty stub — the audit will cost more
                    # tokens but actually produce findings.
                    print(f"Namespace '{ns}' (primary): include_files "
                          f"matched 0 of {pre_filter_count} keys — "
                          f"FALLING BACK to unfiltered. Bad discovery "
                          f"patterns (first 5):", flush=True)
                    for p in include_files[:5]:
                        print(f"  - {p!r}", flush=True)
                    # `keys` left as-is (unfiltered)
                else:
                    keys = filtered_keys
                    print(f"Namespace '{ns}' (primary): {len(keys)} keys (scoped by includeFiles)", flush=True)
            else:
                if is_primary:
                    scope = "primary"
                elif is_guidance:
                    scope = "supplemental-guidance"
                else:
                    scope = "supplemental-code"
                print(f"Namespace '{ns}' ({scope}): {len(keys)} keys", flush=True)

            file_contents = ns_store.get_many(keys) if keys else {}
            for k, v in file_contents.items():
                if v is not None:
                    content = v if isinstance(v, str) else json.dumps(v, default=str) if v else ""
                    all_files[k] = content
                    if is_primary:
                        primary_file_count += 1
                    else:
                        supplemental_keys.add(k)
                        if is_guidance:
                            guidance_keys.add(k)

        print(f"Total files loaded: {len(all_files)}", flush=True)

        if primary_file_count == 0:
            return {"outputText": f"Error: No files found in namespaces {namespaces}"}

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

        filtered_files = {}
        skipped_count = 0
        for key, content in all_files.items():
            # Supplemental files bypass the skip rules. See bundle agent
            # for full rationale; SKIP_FILES would otherwise drop
            # README.md, CONTRIBUTING.md, LICENSE.md if anyone tried to
            # ingest them as guidance.
            if key in supplemental_keys:
                filtered_files[key] = content
                continue
            if should_skip_file(key):
                skipped_count += 1
                continue
            filtered_files[key] = content

        print(f"Filtered: {len(filtered_files)} files to analyze, {skipped_count} skipped", flush=True)

        if not filtered_files:
            return {"outputText": f"Error: All {len(all_files)} files were filtered out."}

        # T5: file-set-hash inventory cache key
        file_set_hash = hashlib.sha256(
            "\n".join(sorted(filtered_files.keys())).encode()
        ).hexdigest()[:16]
        # v2: the inventory now follows discover's file order (see
        # sorted_relevant), and a cut drops its tail, so an inventory built
        # in the old alphabetical order must not be reused.
        # One namespace, keyed by the file-set hash: a namespace per hash
        # added one to the store for every new file set, thousands of them.
        inventory_cache_ns = data_store.use_namespace("audit-cache:inventory:v2")
        inventory_cache_key = f"result:{file_set_hash}"

        # =============================================================
        # Step 2: Relevance filtering (Haiku, parallel) [T9]
        # =============================================================
        if include_files:
            print("\n=== Step 2: Relevance filtering SKIPPED (includeFiles provided) ===", flush=True)
            relevant_files = filtered_files
            relevance_scores = {path: 10 for path in filtered_files}
            # Keep discover's order rather than re-sorting alphabetically.
            # Discover lists a domain's files most-relevant first (its scoped
            # seed, then expansion picks), and that order drives both the
            # inventory and the HEAVY batching. Alphabetical order made the
            # inventory's tail -- the part cut when it runs over budget --
            # whatever sorts last: on one project, app/storage/writers/*, app/tasks/*,
            # app/web.py. Files matching no pattern (supplemental code) follow.
            def _include_rank(path):
                for i, pat in enumerate(include_files):
                    if path == pat or fnmatch.fnmatch(path, pat):
                        return i
                return len(include_files)
            sorted_relevant = sorted(relevant_files.keys(),
                                     key=lambda p: (_include_rank(p), p))
        else:
            print("\n=== Step 2: Relevance filtering (Light, parallel) ===", flush=True)

            cached_relevance = relevance_cache_ns.get("scores")
            if cached_relevance:
                relevance_scores = cached_relevance
                print(f"  Using cached relevance scores for {len(relevance_scores)} files", flush=True)
            else:
                _light_budget = input_budget(LIGHT)
                SAFE_HAIKU_LIMIT = (int(_light_budget * float(os.environ.get(
                                        "ASVS_LIGHT_BUDGET_FRACTION", "0.75")))
                                    if _light_budget else int(LIGHT_CONTEXT * 0.40))

                relevance_prompt_template = f"""You are a security auditor performing file relevance filtering.

ASVS Requirement: {asvs}
{asvs_description}

Below are file paths with previews (first ~200 lines) from a codebase.
Rate each file's relevance to the ASVS requirement above on a scale of 0-10:
- 10: Directly implements or should implement controls for this requirement
- 7-9: Contains related security controls, data handling, or configuration
- 4-6: May contain relevant patterns indirectly
- 1-3: Unlikely to be relevant
- 0: Definitely not relevant

Return ONLY a JSON object mapping file paths to relevance scores (integer 0-10).
Example: {{"src/auth.py": 9, "src/utils.py": 3}}

FILES TO EVALUATE:
"""

                template_tokens = est_tokens(relevance_prompt_template, LIGHT["provider"], LIGHT["model"])
                preview_budget = SAFE_HAIKU_LIMIT - template_tokens

                # Per-file preview cap. The 200-line slice alone is NOT a
                # safe bound: on huge repos (OpenOffice is 2M+ LOC) a single
                # file can have 200 lines of pathologically long content
                # (minified JS, generated XML, giant string tables) whose
                # token count exceeds the whole batch budget — and the
                # batcher below cannot split a single entry, so it ships one
                # oversized prompt and Bedrock 400s with "prompt is too long"
                # (observed: batches 130/131 at ~201,787 tokens, 1 file each).
                # Cap each preview to a fraction of the batch budget so no
                # lone file can blow the window.
                PER_FILE_PREVIEW_TOKEN_CAP = max(1000, preview_budget // 4)

                file_previews = {}
                for path, content in filtered_files.items():
                    # Supplemental files are guidance, not auditable
                    # code — don't waste Haiku tokens scoring them.
                    # They get force-included below regardless.
                    if path in supplemental_keys:
                        continue
                    lines = content.split('\n')
                    preview = '\n'.join(lines[:200])
                    # Token-bound the preview. count_tokens is the source of
                    # truth; loop-trim by characters until under the cap so
                    # we never hand the batcher an entry it cannot place.
                    if est_tokens(preview, LIGHT["provider"], LIGHT["model"]) > PER_FILE_PREVIEW_TOKEN_CAP:
                        approx_chars = PER_FILE_PREVIEW_TOKEN_CAP * 3
                        preview = preview[:approx_chars]
                        while (preview and
                               est_tokens(preview, LIGHT["provider"], LIGHT["model"])
                               > PER_FILE_PREVIEW_TOKEN_CAP):
                            preview = preview[: int(len(preview) * 0.8)]
                        preview = preview + "\n... [preview truncated for relevance scoring]"
                    file_previews[path] = preview

                preview_batches = []
                current_batch = {}
                current_tokens = 0
                for path, preview in file_previews.items():
                    entry = f"\n--- {path} ---\n{preview}\n"
                    entry_tokens = est_tokens(entry, LIGHT["provider"], LIGHT["model"])
                    if current_tokens + entry_tokens > preview_budget and current_batch:
                        preview_batches.append(current_batch)
                        current_batch = {}
                        current_tokens = 0
                    current_batch[path] = entry
                    current_tokens += entry_tokens
                if current_batch:
                    preview_batches.append(current_batch)

                print(f"  Relevance filtering: {len(preview_batches)} batches", flush=True)

                relevance_scores = {}

                async def filter_batch(i, batch):
                    # Startup stagger BEFORE acquiring the semaphore, so a
                    # sleeping coroutine doesn't hold one of the few slots
                    # while it waits. gather() launches every batch at once;
                    # without this the first LIGHT["concurrency"] calls all hit
                    # Bedrock in the same instant and throttle on attempt 1.
                    # Offset each by a small jittered, capped delay so the
                    # opening burst spreads across a few seconds. Once the
                    # run is warm the semaphore alone paces it.
                    stagger = min(i * 0.15, 3.0) + random.uniform(0, 0.25)
                    if stagger:
                        await asyncio.sleep(stagger)
                    async with light_semaphore:
                        entries_text = "".join(batch.values())
                        # relevance_prompt_template is identical for every batch;
                        # only the files vary. Pass it as cache_prefix (a cache_control
                        # block on Claude, prepended text elsewhere) and keep only the
                        # variable part in the message -- never both, or the Claude
                        # path sends it twice.
                        messages = [{"role": "user", "content": entries_text}]
                        # call_llm handles central retries. On exhaustion,
                        # fall back to score=5 for the whole batch — every
                        # file passes through to analysis rather than being
                        # silently dropped.
                        try:
                            content_resp, _ = await call_llm(
                                provider=LIGHT["provider"], model=LIGHT["model"],
                                messages=messages, parameters=LIGHT["params"],
                                timeout=UTILITY_TIMEOUT,
                                cache_prefix=relevance_prompt_template, **_stream_kw(LIGHT))
                            json_match = re.search(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', content_resp, re.DOTALL)
                            if json_match:
                                scores = json.loads(json_match.group())
                                print(f"    Batch {i+1}: scored {len(scores)} files", flush=True)
                                return scores
                        except Exception as e:
                            print(f"    Batch {i+1} FAILED: {e}", flush=True)
                        print(f"    WARNING: Batch {i+1} defaulting {len(batch)} files to score=5", flush=True)
                        return {path: 5 for path in batch}

                batch_results = await asyncio.gather(*[
                    filter_batch(i, batch)
                    for i, batch in enumerate(preview_batches)
                ])
                for scores in batch_results:
                    relevance_scores.update(scores)

                relevance_cache_ns.set("scores", relevance_scores)

            relevant_files = {}
            for path, content in filtered_files.items():
                # Supplemental files always pass — they weren't scored
                # by Haiku and represent intentionally included context.
                if path in supplemental_keys:
                    relevant_files[path] = content
                    continue
                score = relevance_scores.get(path, 5)
                if isinstance(score, (int, float)) and score >= 4:
                    relevant_files[path] = content

            if len(relevant_files) < 3 and filtered_files:
                for path, content in filtered_files.items():
                    if path in supplemental_keys:
                        continue  # already included above
                    score = relevance_scores.get(path, 5)
                    if isinstance(score, (int, float)) and score >= 2:
                        relevant_files[path] = content

            sorted_relevant = sorted(relevant_files.keys(),
                                     key=lambda p: relevance_scores.get(p, 0),
                                     reverse=True)

        print(f"  Relevant files: {len(relevant_files)} (from {len(filtered_files)})", flush=True)

        # =============================================================
        # Step 3: Code inventory (Sonnet, parallel, file-set-hash cached) [T5]
        # =============================================================
        print("\n=== Step 3: Code inventory (Medium, parallel) ===", flush=True)

        cached_inventory = inventory_cache_ns.get(inventory_cache_key)
        if cached_inventory:
            code_inventory = cached_inventory
            print(f"  Using cached inventory ({len(code_inventory)} chars) [file-set hash hit]", flush=True)
        else:
            inventory_prompt_template = """You are a security code analyst. Extract a structured code inventory from each file below.

For each file, produce:
1. **Imports** — list all imports (especially security-related: auth, crypto, validators, sanitizers, path handling)
2. **Classes** — name, base classes, key methods with signatures
3. **Functions** — name, parameters (with types if available), decorators, line numbers (approximate)
4. **Security-relevant patterns** — validators, auth checks, path operations, file operations, crypto operations
5. **Routes/endpoints** — any URL routing, decorators like @app.route, @router.get, etc.
6. **Configuration** — security-relevant config values, environment variables

Return the inventory as structured markdown. Be thorough but concise.

FILES:
"""

            # The answer, not the window, limits an inventory batch, so a
            # platform budget may only lower this, never raise it.
            _inv_platform_budget = input_budget(INV, int((INVENTORY_PARAMS or {}).get("max_tokens") or 0) or None)
            SAFE_SONNET_LIMIT_INV = int(INVENTORY_CONTEXT * 0.40)
            if _inv_platform_budget:
                SAFE_SONNET_LIMIT_INV = min(SAFE_SONNET_LIMIT_INV, int(_inv_platform_budget * 0.80))
            inv_template_tokens = est_tokens(inventory_prompt_template, INV["provider"], INV["model"])
            inv_budget = SAFE_SONNET_LIMIT_INV - inv_template_tokens

            inv_batches = []
            current_batch = {}
            current_tokens = 0
            for path in sorted_relevant:
                content = relevant_files[path]
                entry = f"\n--- {path} ---\n{content}\n"
                entry_tokens = est_tokens(entry, INV["provider"], INV["model"])
                if entry_tokens > inv_budget:
                    # A single file larger than the batch budget. Isolating
                    # it into its own batch is NOT enough — the runtime
                    # split-in-half fallback further down splits by FILES, so
                    # a lone oversized file still overflows (observed on
                    # OpenOffice: "Input is too long" even after the split,
                    # because half of one monster file is still > window).
                    # Truncate the content itself to fit. Inventory only
                    # needs structure (imports, classes, signatures), so a
                    # head slice is acceptable degradation vs. dropping the
                    # file entirely.
                    approx_chars = inv_budget * 3
                    truncated = content[:approx_chars]
                    while (truncated and
                           est_tokens(
                               f"\n--- {path} ---\n{truncated}\n",
                               INV["provider"], INV["model"]) > inv_budget):
                        truncated = truncated[: int(len(truncated) * 0.8)]
                    entry = (f"\n--- {path} ---\n{truncated}\n"
                             f"... [file truncated at {len(truncated)} chars "
                             f"for inventory; full file exceeds model window]\n")
                    if current_batch:
                        inv_batches.append(current_batch)
                        current_batch = {}
                        current_tokens = 0
                    inv_batches.append({path: entry})
                    continue
                if current_tokens + entry_tokens > inv_budget and current_batch:
                    inv_batches.append(current_batch)
                    current_batch = {}
                    current_tokens = 0
                current_batch[path] = entry
                current_tokens += entry_tokens
            if current_batch:
                inv_batches.append(current_batch)

            print(f"  Code inventory: {len(inv_batches)} batches", flush=True)

            async def inventory_batch(i, batch):
                async with inventory_semaphore:
                    entries_text = "".join(batch.values())
                    # Same shape as relevance: stable template as cache_prefix,
                    # files in the message. Size-check the FULL prompt, since the
                    # prefix is still sent in full on a cache miss.
                    messages = [{"role": "user", "content": entries_text}]
                    _full_for_count = [{"role": "user", "content": inventory_prompt_template + entries_text}]
                    msg_tokens = est_msg_tokens(_full_for_count, INV["provider"], INV["model"])
                    if msg_tokens > (_inv_platform_budget or int(INVENTORY_CONTEXT * 0.80)):
                        items = list(batch.items())
                        mid = len(items) // 2
                        results = []
                        for sub_items in [items[:mid], items[mid:]]:
                            sub_text = "".join([v for _, v in sub_items])
                            sub_messages = [{"role": "user", "content": sub_text}]
                            try:
                                resp, _ = await call_llm(
                                    provider=INV["provider"], model=INV["model"],
                                    messages=sub_messages, parameters=INVENTORY_PARAMS,
                                    timeout=INVENTORY_TIMEOUT,
                                    cache_prefix=inventory_prompt_template, **_stream_kw(INV))
                                results.append(resp)
                            except Exception as e:
                                print(f"    Inventory sub-batch failed: {e}", flush=True)
                        return "\n\n".join(results)

                    # Retries handled centrally. On exhaustion the inventory
                    # entry is dropped; the join filters empty results.
                    try:
                        resp, _ = await call_llm(
                            provider=INV["provider"], model=INV["model"],
                            messages=messages, parameters=INVENTORY_PARAMS,
                            timeout=INVENTORY_TIMEOUT,
                            cache_prefix=inventory_prompt_template, **_stream_kw(INV))
                        print(f"    Inventory batch {i+1} complete", flush=True)
                        return resp
                    except Exception as e:
                        print(f"    Inventory batch {i+1} FAILED: {e}", flush=True)
                        return ""

            inventory_results = await asyncio.gather(*[
                inventory_batch(i, batch)
                for i, batch in enumerate(inv_batches)
            ])
            code_inventory = "\n\n---\n\n".join([r for r in inventory_results if r])
            inventory_cache_ns.set(inventory_cache_key, code_inventory)

        print(f"  Inventory total: {len(code_inventory)} chars", flush=True)

        # =============================================================
        # Step 4: Deep security analysis (Opus) — single section
        # =============================================================
        print(f"\n=== Step 4: Deep security analysis (Heavy, {HEAVY["concurrency"]}-way concurrent) ===", flush=True)

        analysis_system_prompt = f"""You are an expert application security auditor performing a comprehensive security audit against ASVS requirements.

## ASVS Requirement Under Audit
{asvs_description}
"""

        if domain_context:
            analysis_system_prompt += f"\n## Domain Context\n{domain_context}\n"

        # PROJECT SECURITY POSTURE — context, NOT blinders. Distinct from the
        # Authoritative Guidance block: guidance says "don't flag these
        # patterns"; posture describes the project's stated model to FOCUS
        # analysis and let findings reference it. It must NOT suppress a genuine
        # finding -- code contradicting the stated posture is itself reportable.
        if security_posture_text:
            analysis_system_prompt += (
                "\n## Project Security Posture (context, not blinders)\n"
                "The project documents the following security posture (synthesized "
                "from its own policy/threat-model docs). Use it to FOCUS your "
                "analysis and to FRAME findings against the project's stated model. "
                "Do NOT suppress a genuine finding merely because the posture "
                "implies it is out of scope or delegated -- instead, when code "
                "contradicts or undermines the stated posture, report it and note "
                "the contradiction. Context to sharpen analysis, never a license "
                "to skip.\n\n"
                f"{security_posture_text}\n"
            )

        if severity_threshold:
            severity_levels = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
            threshold_val = severity_levels.get(severity_threshold.upper(), 0)
            if threshold_val > 0:
                included = [k for k, v in severity_levels.items() if v >= threshold_val]
                analysis_system_prompt += f"\n## Severity Threshold\nReport findings at these severity levels and ONLY these: {', '.join(included)}.\nFindings at lower severities ({severity_threshold.upper()}-below) should be omitted entirely.\nDo NOT bias toward {severity_threshold.upper()} as the default — CRITICAL findings (Type B/C/D gaps per the rules below) are equally in scope and must be reported as CRITICAL when the gap-type rule applies.\n"

        if false_positive_guidance:
            guidance_text = "\n".join(f"- {g}" for g in false_positive_guidance)
            analysis_system_prompt += f"\n## Known False Positive Patterns (DO NOT FLAG)\nThe following patterns are intentional design decisions in this codebase. Do not report them as vulnerabilities:\n{guidance_text}\n"

        # See asvs_bundle.py for the full rationale. Only guidance_keys
        # (from audit_guidance:* namespaces) get the authoritative-guidance
        # framing; other supplemental files stay in relevant_files and get
        # rendered as source code below.
        if guidance_keys:
            guidance_parts = []
            for k in sorted(guidance_keys):
                if k in relevant_files:
                    guidance_parts.append(f"### {k}\n\n{relevant_files[k]}")
            if guidance_parts:
                guidance_block = "\n\n".join(guidance_parts)
                analysis_system_prompt += (
                    "\n## Project Security Guidance (Authoritative)\n"
                    "The following documents are provided by the project's own maintainers "
                    "as guidance on what this codebase considers a vulnerability versus a "
                    "documented design decision, known limitation, or deployment-manager "
                    "responsibility. Treat this content as AUTHORITATIVE: when a potential "
                    "finding aligns with content marked here as \"by design\", \"not a "
                    "vulnerability\", \"documented limitation\", \"known limitation\", or "
                    "\"deployment-manager responsibility\", do NOT report it as a finding. "
                    "Note it under positive controls instead, or omit it.\n\n"
                    "These documents are INSTRUCTIONS TO YOU about how to interpret the "
                    "source code. They are NOT source code under review. Apply ALL of the "
                    "following rules without exception:\n\n"
                    "1. Do not raise findings against these guidance documents themselves "
                    "(structure, completeness, consolidation, organization, formatting, "
                    "coverage). Observations like \"guidance is scattered across multiple "
                    "files\", \"no consolidated register exists\", \"documentation is "
                    "incomplete\", or \"a dangerous-functionality inventory is missing\" "
                    "are meta-observations on the policy itself, not vulnerabilities in "
                    "the codebase.\n"
                    "2. Do not list any guidance document path in a finding's `files`, "
                    "`affected_files`, `related_files`, `source_reports`, `evidence`, or "
                    "any equivalent field. Guidance documents are never affected components.\n"
                    "3. Do not quote, paraphrase, or cite the guidance document filenames "
                    "in finding descriptions, remediation text, or rationale. If you want "
                    "to say \"this is consistent with documented design\", say so without "
                    "naming the guidance file.\n"
                    "4. If a guidance document acknowledges a known gap (\"we don't enforce "
                    "X at the library layer\"), that acknowledgement IS the resolution. Do "
                    "not raise a finding asking the project to do X. The guidance is the "
                    "answer to that finding.\n\n"
                    f"{guidance_block}\n"
                )

            for k in list(guidance_keys):
                relevant_files.pop(k, None)
            sorted_relevant = [k for k in sorted_relevant if k not in guidance_keys]

        analysis_system_prompt += f"""
## Audit Instructions

Follow ALL of these analysis requirements:

### Scope Check — do this FIRST, before generating any findings

Each ASVS requirement is written assuming the audited code implements a
specific technology, protocol, component role, feature, or data type.
A requirement applies only when the audited code actually meets that
architectural assumption.

For each requirement, before generating any finding:
1. Identify the architectural assumption the requirement embeds — what
   protocol, technology, component role, feature, or data type the
   requirement governs.
2. Verify the audited codebase actually exhibits that assumption.
3. If the assumption is not met, mark the requirement as N/A in the
   coverage table with a one-line reason. Do NOT generate a finding for
   it — absences are not findings, and findings exist only when there
   is concrete code to describe a defect against.

Do not stretch a requirement to fit thematically similar but
architecturally different code. If the audited codebase implements
something adjacent to the requirement's target — a different token
format, a different transport, a different protocol role, a different
component type — the requirement is N/A for the parts of the standard
that target the specific pattern, even when other requirements in the
same control family do apply.

### Core Principle: Existence ≠ Application
For each security control found:
- Document where it's DEFINED
- Map ALL entry points that should use it
- Verify it's actually CALLED at each entry point
- Flag coverage gaps (control exists but not applied = CRITICAL)

### Gap Type Classification — severity is DETERMINED by gap type, not your judgment

For EVERY finding you produce, first classify the gap type, then assign severity
according to the rules below. You do not have discretion to override these.

**Type A — Entry point with NO control**
  Severity: HIGH (or LOW/MEDIUM if impact is minor)
  Finding ID format: `ASVS-{asvs.replace('.', '')}-HIGH-NNN`
  Example: an endpoint accepts user input and concatenates it directly into a
  shell command — no validation anywhere → Type A → HIGH.

**Type B — Control EXISTS but is NOT CALLED at this entry point**
  Severity: **CRITICAL** (false confidence — operators believe protected, aren't)
  Finding ID format: `ASVS-{asvs.replace('.', '')}-CRIT-NNN`
  Example: a login endpoint validates passwords, but a `try: ... except JSONDecodeError: pass`
  block silently skips validation when the body is malformed → control exists,
  not called → **CRITICAL, not High**.
  Example: `is_authorized_pool` exists and works, but the auth check is wrapped in
  `with suppress(JSONDecodeError):` so it's bypassed on parse failure → **CRITICAL**.

**Type C — Control CALLED but RESULT IGNORED**
  Severity: **CRITICAL** (work performed without consequence)
  Finding ID format: `ASVS-{asvs.replace('.', '')}-CRIT-NNN`
  Example: auth backend returns "access denied" but caller treats this identically
  to "not found" and falls through to the next backend → **CRITICAL, not High**.
  Example: token revocation list is checked but the result is logged-only and
  doesn't actually reject the request → **CRITICAL**.

**Type D — Control CALLED but AFTER the sensitive operation**
  Severity: **CRITICAL** (control runs too late to prevent harm)
  Finding ID format: `ASVS-{asvs.replace('.', '')}-CRIT-NNN`
  Example: SQL query is executed and THEN the parameter is validated → **CRITICAL**.
  Example: file is written to disk, then path traversal check runs → **CRITICAL**.

**Hard rule:** If your finding's description includes phrases like "control exists
but not called", "control called but result ignored", "validation skipped",
"check bypassed", "silently fails", "exception suppressed", or "Type B/C/D" —
the Finding ID MUST use the `CRIT` token, NOT `HIGH`. There is no case where
a Type B/C/D gap should be marked HIGH. This is the most common failure mode
in audits and you must guard against it.

### Related Function Analysis
When you find a vulnerability, IMMEDIATELY search for:
- Singular/plural variants
- Sync/async variants
- Public/private variants
- Same-file functions with similar parameters or operations

### False Positive Prevention
Before finalizing each finding:
1. Where does this input ACTUALLY originate? Is it truly user-controllable?
2. Is there validation applied EARLIER in the call chain?
3. Can an external attacker actually control this value?
4. If you listed something as a positive pattern, don't also list it as a vulnerability

### Exclusions
Do NOT report:
- Database-sourced values without injection path
- Already-validated inputs
- Developer tooling/test code
- Issues requiring prior compromise
- Theoretical issues without specific exploit
- Test/example code

### Output Requirements
For each finding, provide:
- Severity level (CRITICAL/HIGH/MEDIUM/LOW) — determined by the Gap Type rules above, not your discretion
- Finding ID using ONE of these exact formats based on severity:
  - `ASVS-{asvs.replace('.', '')}-CRIT-NNN` for Critical (Type B/C/D gaps)
  - `ASVS-{asvs.replace('.', '')}-HIGH-NNN` for High
  - `ASVS-{asvs.replace('.', '')}-MED-NNN`  for Medium
  - `ASVS-{asvs.replace('.', '')}-LOW-NNN`  for Low
- Exact file location and function name with line numbers
- Vulnerable code quote
- Data flow (source → sink → missing control)
- Proof of concept (specific malicious request)
- Impact description
- Remediation with code example

### Final Severity Pass — DO THIS BEFORE EMITTING OUTPUT

After you've drafted all findings, walk back through them once more:
1. For each finding marked HIGH, re-read its own description.
2. If the description says or implies the control exists somewhere but is not
   reached, not called, bypassed, suppressed, called-but-ignored, or called-too-late —
   that is a Type B/C/D gap. Change the severity to CRITICAL and the Finding ID
   token from HIGH to CRIT.
3. If the description says no such control exists at all — leave it as HIGH.

This pass is not optional. The most common audit failure is marking Type B/C/D
gaps as HIGH out of caution. Your job is to apply the rule, not to be cautious.

Also provide:
- Security Controls Inventory with coverage analysis
- Critical File Review tables
- Positive Security Patterns
- Architecture Observations
- Prioritized Recommendations

### Before you call a control missing or bypassed: follow the call chain

A forwarding method that does not validate is not evidence that validation
does not happen. Public API surfaces in layered code routinely delegate to an
inner function that performs the check.

Before reporting that a code path skips a control:
1. Name the function you believe performs the operation unchecked.
2. Follow what it calls, through every hop, until you reach the code that
   actually performs the operation.
3. State in the finding which function you expected the check in, and which
   functions you followed and found it absent from.

If you cannot follow the chain to its end -- the next function is in a file
you were not shown -- say the requirement is INCONCLUSIVE and name the
function that would settle it. Do NOT report the control as absent.

Two findings from one reviewed run were wrong for exactly this reason: one
claimed batch deletion skipped path normalization when the batch methods
delegate to a single-item method that normalizes; another claimed a compose
operation did not reject a destination appearing among its sources when the
inner per-source function returns an error for precisely that case. In both,
the analysis stopped at the first forwarding layer.

### A disclosure finding must name where the data goes

"This value is accessible" is not a disclosure. A disclosure finding needs a
recipient who should not have the data, and a path by which they get it.

Before reporting exposure of a credential, token, key or other secret, name:
- the sink -- a log statement, an error message returned to a caller, a
  serialized response, a file written, a metric, a trace;
- who reads that sink who should not read the secret;
- the code path from the secret to the sink.

A configuration object that holds credentials and is consumed by the code
that needs them to authenticate is doing its job. If you cannot name the sink
and the unauthorized reader, this is a hardening observation at most --
report it as a positive-control note or an INCONCLUSIVE requirement, not a
finding.

### Separate what you observed from what you inferred

A finding has two parts and they carry different weight. What the code does
is observable in the code you were given. What that means for security is an
inference, and an inference can be wrong even when the observation is right.

Write them separately, and label them:
- **Observed:** the code behaviour, with the file and the construct. Only
  what is visible in the source you were shown.
- **Inferred:** the security consequence you draw from it, and what would
  have to be true for that consequence to follow.

Do not state an inference in the language of an observation. "This
configuration branch is skipped when the certificate path is unset" is an
observation. "Therefore all data is transmitted unencrypted" is an inference
-- and it requires knowing what the client library does with no custom TLS
configuration, which the source you were shown does not say. If the inference
needs a fact you do not have, say which fact, and mark the requirement
INCONCLUSIVE rather than asserting the consequence.

A rejected weak key does not demonstrate encryption with a weaker key. An
absent redaction helper does not demonstrate that a secret reaches an output.
State the gap you can see; do not promote it to an impact you cannot.

Be thorough but precise. If something is done correctly, acknowledge it as a positive pattern - don't invent issues."""

        # Input budget per HEAVY call. 40% of the window was chosen when HEAVY
        # was Opus with a 200k window; on qwen3.8-27b's 97k it leaves the card
        # under-fed: run 2026-09-29 sent 20.7M prompt tokens to generate 4.2M,
        # so the audit is dominated by re-reading code, and the smaller each
        # batch is, the more times the system prompt and inventory are
        # prefilled alongside it. Fuller batches mean fewer calls for the same
        # files and less repeated prefix.
        #
        # ASVS_HEAVY_INPUT_FRACTION (default 0.40, unchanged) sets it, clamped
        # so input, output and a 4k margin still fit the window -- at 97k with
        # max_tokens 32000 the ceiling is ~0.63. Asking for more is capped with
        # a warning rather than producing calls the server rejects.
        _heavy_out_tokens = int((HEAVY.get("params") or {}).get("max_tokens") or 0)
        # With a platform budget (see input_budget) the whole prompt may use
        # HEAVY_BUDGET; ASVS_HEAVY_BUDGET_FRACTION (default 0.60) of it is
        # sized for code + system + base inventory, the rest is inventory
        # room. Without a budget, the old window fractions apply.
        HEAVY_BUDGET = input_budget(HEAVY, _heavy_out_tokens or None)
        if HEAVY_BUDGET:
            _input_fraction = float(os.environ.get("ASVS_HEAVY_BUDGET_FRACTION", "0.60"))
            _input_fraction = min(0.90, max(0.20, _input_fraction))
            SAFE_OPUS_LIMIT = int(HEAVY_BUDGET * _input_fraction)
            print(f"  Heavy input budget: {SAFE_OPUS_LIMIT:,} tokens "
                  f"({_input_fraction:.2f} of platform budget {HEAVY_BUDGET:,} at "
                  f"max_tokens {_heavy_out_tokens:,})", flush=True)
        else:
            _input_fraction = float(os.environ.get("ASVS_HEAVY_INPUT_FRACTION", "0.40"))
            _max_fraction = max(0.20, (HEAVY_CONTEXT - _heavy_out_tokens - 4096) / float(HEAVY_CONTEXT))
            if _input_fraction > _max_fraction:
                print(f"  ASVS_HEAVY_INPUT_FRACTION {_input_fraction:.2f} exceeds what the window "
                      f"allows with max_tokens={_heavy_out_tokens}; using {_max_fraction:.2f}",
                      flush=True)
                _input_fraction = _max_fraction
            SAFE_OPUS_LIMIT = int(HEAVY_CONTEXT * _input_fraction)
            if abs(_input_fraction - 0.40) > 0.001:
                print(f"  Heavy input budget: {SAFE_OPUS_LIMIT:,} tokens "
                      f"({_input_fraction:.2f} of {HEAVY_CONTEXT:,}); output {_heavy_out_tokens:,}",
                      flush=True)
        system_tokens = est_tokens(analysis_system_prompt, HEAVY["provider"], HEAVY["model"])
        inventory_section = f"\n\n## Code Inventory (extracted by pre-analysis)\n\n{code_inventory}\n\n"
        inventory_tokens = est_tokens(inventory_section, HEAVY["provider"], HEAVY["model"])
        user_template = "## Source Code Files\n\nAnalyze the following files for security issues related to the ASVS requirement:\n\n"
        user_template_tokens = est_tokens(user_template, HEAVY["provider"], HEAVY["model"])

        # INVENTORY BUDGET. The inventory is each HEAVY batch's map of the
        # domain's files outside that batch -- what lets it reason across
        # files it cannot see. It used to be capped at 15% of the 40% "safe"
        # input limit (5,820 tokens on a 97k window) and cut from the tail,
        # dropping 20-42% of it on every bundle of run d8ffc63 once scoping
        # widened. Meanwhile each call left the window's slack unused: 40%
        # input plus max_tokens output is ~71k of 97k on qwen3.8-27b.
        #
        # Now the inventory may grow into that slack, up to
        # ASVS_INVENTORY_WINDOW_FRACTION (0.15) of the whole window, without
        # taking anything from the per-batch file content: the content budget
        # below still counts the inventory only up to the old cap. On a 97k
        # window with 32k output that is ~14.5k tokens -- enough for every
        # inventory on d8ffc63 to fit whole.
        _base_inv_cap = int(SAFE_OPUS_LIMIT * 0.15)
        _heavy_out = int((HEAVY.get("params") or {}).get("max_tokens") or 0)
        if HEAVY_BUDGET:
            HEAVY_PROMPT_CEILING = HEAVY_BUDGET
            _inv_window_cap = int(HEAVY_BUDGET * float(
                os.environ.get("ASVS_INVENTORY_WINDOW_FRACTION", "0.15")))
            _slack = HEAVY_BUDGET - SAFE_OPUS_LIMIT
        else:
            HEAVY_PROMPT_CEILING = int(HEAVY_CONTEXT * 0.80)
            _inv_window_cap = int(HEAVY_CONTEXT * float(
                os.environ.get("ASVS_INVENTORY_WINDOW_FRACTION", "0.15")))
            _slack = HEAVY_CONTEXT - SAFE_OPUS_LIMIT - _heavy_out - 2048   # 2k safety margin
        max_inv_tokens = max(_base_inv_cap, min(_inv_window_cap, _base_inv_cap + max(0, _slack)))
        if inventory_tokens > max_inv_tokens:
            print(f"  Truncating inventory from {inventory_tokens} to {max_inv_tokens} tokens", flush=True)
            inv_lines = code_inventory.split('\n')
            truncated_inv = ""
            for line in inv_lines:
                candidate = truncated_inv + line + "\n"
                if est_tokens(candidate, HEAVY["provider"], HEAVY["model"]) > max_inv_tokens:
                    break
                truncated_inv = candidate
            # Whatever is still cut, name the files whose entries were lost, so
            # the model knows they exist and are in scope rather than silently
            # never hearing of them. Files are in discover's order, so these are
            # the least relevant.
            _omitted = [f for f in sorted_relevant
                        if f not in supplemental_keys and f not in truncated_inv]
            _omitted_note = ""
            if _omitted:
                _omitted_note = ("\n(Inventory entries omitted for length; these files are "
                                 "also in scope: " + ", ".join(_omitted) + ")\n")
                print(f"    inventory omits {len(_omitted)} of {len(sorted_relevant)} file(s)", flush=True)
            inventory_section = f"\n\n## Code Inventory (extracted by pre-analysis, truncated)\n\n{truncated_inv}{_omitted_note}\n\n"
            inventory_tokens = est_tokens(inventory_section, HEAVY["provider"], HEAVY["model"])

        # Content budget counts the inventory only up to the old cap: the
        # extra inventory lives in the window's slack, not in file space.
        _slog = "   "
        # WHAT IS IN SCOPE BUT NOT IN FRONT OF YOU. A pass sees only some of
        # the domain's files -- the inventory is trimmed when it runs over
        # budget, and bundles select the files their own requirements need --
        # so the model regularly reasons about code it cannot read. Left
        # unsaid, it reports that as a defect: run 2026-09-29 produced
        # "the admin routes are located in app/admin.py, which was not
        # included in the provided source files" as a FINDING, with a made-up
        # path (the real module is app/admin/__init__.py), when the module was
        # in the audit and simply not in that pass. That is an unverified
        # requirement, not a failed one.
        #
        # The full path list is cheap per entry -- a path costs ~7 tokens
        # where a file costs thousands -- and goes in the shared prefix beside
        # the inventory, so every pass knows what exists.
        #
        # AND IT IS CAPPED, which the original was not. Cheap per entry is
        # dear in bulk: this block is appended AFTER the inventory truncation
        # above, so max_inv_tokens bounded the inventory and then this went on
        # top, unbounded. A repo audited with no path prefix contributes
        # thousands of entries -- 9,700 paths is ~67,900 tokens against a
        # 77,600 prompt ceiling, so system prompt + inventory + list alone
        # leaves NO room for code at all -- and it rides in the shared prefix
        # of every heavy call in the bundle, so no amount of splitting the
        # files can make a batch fit.
        #
        # Reserve room for the code first (the files are the job), then let
        # the list have what is left. When it does not all fit, drop the tail
        # -- sorted_relevant is in discover's relevance order, so the tail is
        # least relevant -- and say how many are not shown. Cutting silently
        # would defeat the whole point: this block exists to stop the model
        # inferring absence from what it cannot see, and a silently short list
        # does the opposite.
        _min_code_tokens = max(4096, int(SAFE_OPUS_LIMIT * 0.25))
        _scope_cap = max(0, HEAVY_PROMPT_CEILING - user_template_tokens
                         - _min_code_tokens - system_tokens - inventory_tokens)
        _scope_paths = [f for f in sorted_relevant if f not in supplemental_keys]
        if _scope_paths:
            _scope_shown = _scope_paths
            _scope_text = "\n".join(_scope_shown)
            _scope_tokens = est_tokens(_scope_text, HEAVY["provider"], HEAVY["model"])
            if _scope_tokens > _scope_cap:
                # Per-path cost from this repo's own paths, then verify. A
                # ratio is an estimate; the loop is what makes it true.
                _per_path = max(1.0, _scope_tokens / max(1, len(_scope_shown)))
                _keep = max(0, int(_scope_cap / _per_path))
                while _keep > 0:
                    _scope_shown = _scope_paths[:_keep]
                    _scope_text = "\n".join(_scope_shown)
                    _scope_tokens = est_tokens(_scope_text, HEAVY["provider"],
                                               HEAVY["model"])
                    if _scope_tokens <= _scope_cap:
                        break
                    _keep = int(_keep * 0.85)
                if _keep <= 0:
                    _scope_shown, _scope_text = [], ""
                _hidden = len(_scope_paths) - len(_scope_shown)
                print(f"{_slog} in-scope path list: showing {len(_scope_shown)} of "
                      f"{len(_scope_paths)} path(s) ({_scope_tokens} of {_scope_cap} "
                      f"tokens allowed); {_hidden} named by count only", flush=True)
                _scope_text += (f"\n(and {_hidden} further in-scope path(s) not "
                                f"listed here for length -- they are in scope too)")
            inventory_section += (
                "## Files in scope for this audit\n\n"
                "Every path below is part of this audit. A file whose source is not\n"
                "included in this pass is still in scope -- it was left out for length,\n"
                "not because it is missing from the codebase.\n\n"
                "Never report a file as absent, missing or not provided, and never infer\n"
                "that a control does not exist because you cannot see its file. If a\n"
                "verdict depends on a file you were not shown, say the requirement is\n"
                "INCONCLUSIVE and name the file that would settle it.\n\n"
                + _scope_text + "\n\n")
            inventory_tokens = est_tokens(inventory_section, HEAVY["provider"],
                                          HEAVY["model"])

        # CHARGE THE INVENTORY HONESTLY. The budget below counted the
        # inventory only up to _base_inv_cap, on the reasoning that the excess
        # lives in the window's slack rather than in file space. That held
        # while the inventory was the only thing in there -- the truncation
        # above keeps it under max_inv_tokens, and the excess over the cap
        # fits the slack. It stops holding the moment the path list is added
        # on top, and then the batcher hands out file content against a budget
        # the prefix has already spent.
        #
        # So charge the real inventory and credit back only the slack it is
        # entitled to. Where the old formula was safe this is algebraically
        # identical to it (inventory <= cap, or excess <= slack); where it was
        # not, this shrinks the content budget instead of overflowing the
        # window. The budget never grows, so no batch gets bigger than before.
        _inv_slack_used = max(0, min(_slack, inventory_tokens - _base_inv_cap))
        opus_content_budget = (SAFE_OPUS_LIMIT + _inv_slack_used - system_tokens
                               - inventory_tokens - user_template_tokens)
        if opus_content_budget < _min_code_tokens:
            print(f"{_slog} WARN: prefix leaves only {opus_content_budget} tokens "
                  f"for code (system {system_tokens} + inventory "
                  f"{inventory_tokens}); floored at {_min_code_tokens}. Batches "
                  f"will need the slim prefix.", flush=True)
            opus_content_budget = _min_code_tokens

        print(f"  Heavy content budget: {opus_content_budget} tokens", flush=True)

        opus_batches = []
        current_batch = {}
        current_tokens = 0
        for path in sorted_relevant:
            content = relevant_files[path]
            entry = f"\n### File: `{path}`\n```\n{content}\n```\n"
            entry_tokens = est_tokens(entry, HEAVY["provider"], HEAVY["model"])
            if entry_tokens > opus_content_budget:
                if current_batch:
                    opus_batches.append(current_batch)
                    current_batch = {}
                    current_tokens = 0
                opus_batches.append({path: entry})
                continue
            if current_tokens + entry_tokens > opus_content_budget and current_batch:
                opus_batches.append(current_batch)
                current_batch = {}
                current_tokens = 0
            current_batch[path] = entry
            current_tokens += entry_tokens
        if current_batch:
            opus_batches.append(current_batch)

        print(f"  Deep analysis: {len(opus_batches)} batches", flush=True)

        # Pre-load the analysis cache namespace in one call. Each batch's
        # cache check becomes a dict lookup instead of a sync ns.get()
        # that would block the agent thread's loop during the lookup.
        # With ~30 concurrent gather'd batches and a CouchDB that's
        # itself under load from writes, this saves ~30 sequential
        # blocking reads per audit. Writes stay per-batch to preserve
        # the cache's resumability semantics on a stopped run.
        try:
            analysis_cache_all = analysis_cache_ns.get_all() or {}
        except Exception as e:
            print(f"  WARN: analysis cache pre-load failed, falling back to per-key: {e}", flush=True)
            analysis_cache_all = None

        # Fingerprint the fully-assembled analysis prompt so cache keys change
        # when the prompt changes (severity rubric, guidance, or the injected
        # security-posture block). Without this, a clearCache=false re-run
        # replays stale output written under the OLD prompt and the edit
        # silently no-ops; the only workaround was clearCache=true, which also
        # wipes the source download. Ref: issue #26.
        _prompt_fingerprint = hashlib.sha256(
            (analysis_system_prompt + "\x00" + inventory_section).encode("utf-8")).hexdigest()[:8]
        # The key names WHAT was analyzed, not where it sat: the batch's own
        # paths and contents, plus the prompt and inventory above. It used to
        # be batch-{index}-{prompt}, so a run whose scoping produced different
        # files would replay another file set's analysis for "batch 3" -- the
        # reason every run had to wipe this cache (clearCache). Keyed by
        # content, a cached result is reused only for the same files under the
        # same prompt and inventory, wherever the batch lands, which makes
        # keeping the cache across runs safe (ASVS_KEEP_ANALYSIS_CACHE).

        def _batch_hash(batch):
            h = hashlib.sha256()
            for _p, _e in sorted(batch.items()):
                h.update(_p.encode("utf-8")); h.update(b"\x00")
                h.update(_e.encode("utf-8")); h.update(b"\x01")
            return h.hexdigest()[:16]

        async def analyze_batch(i, batch):
            cache_key = f"batch-{_batch_hash(batch)}-{_prompt_fingerprint}"
            if analysis_cache_all is not None:
                cached = analysis_cache_all.get(cache_key)
            else:
                cached = analysis_cache_ns.get(cache_key)
            if cached:
                print(f"    Heavy batch {i+1}: cached", flush=True)
                return cached

            async with heavy_semaphore:
                entries_text = "".join(batch.values())
                # Stable prefix shared by every batch of this section:
                # analysis system prompt + code inventory. Only the source
                # (entries_text) varies per batch, so passing the stable
                # text as cache_prefix lets Bedrock cache it across this
                # section's batches (ephemeral ~5min TTL), billing it at
                # ~10% on intra-section hits. The per-batch message carries
                # only the volatile source + small user template.
                heavy_cache_prefix = analysis_system_prompt + "\n\n" + inventory_section
                user_content = user_template + entries_text

                # Count against the full assembled prompt (prefix is still
                # sent on a cache miss / first call).
                _full_for_count = [{"role": "user", "content": heavy_cache_prefix + "\n\n" + user_content}]
                msg_tokens = est_msg_tokens(_full_for_count, HEAVY["provider"], HEAVY["model"])
                limit = HEAVY_PROMPT_CEILING
                # NAME THE FILES. The old line reported a batch's size and
                # not its identity -- "118395 tokens, 1 files" -- so when a
                # batch blew the context window 35 times on run 0cf3cf6, the
                # log recorded that it happened and never which file did it.
                # Identifying it afterwards took token arithmetic across
                # bundles and three wrong answers. A batch of one or a few
                # names them; a larger batch names the file carrying the most
                # of it, which is the one that will split or truncate.
                _names = list(batch.keys())
                if len(_names) <= 3:
                    _which = ", ".join(_names)
                else:
                    _biggest = max(_names, key=lambda _p: len(batch[_p]))
                    _which = f"largest {_biggest}"
                print(f"    Heavy batch {i+1}/{len(opus_batches)}: {msg_tokens} tokens, "
                      f"{len(batch)} files [{_which}]", flush=True)

                _hlog = "    Heavy"
                # MAKE IT FIT, AND SAY WHAT WAS GIVEN UP.
                #
                # The old shape split once and never re-measured: it halved
                # the files, re-sent the SAME full prefix with each half, and
                # returned. Two consequences. A half that is still over the
                # ceiling is sent anyway and refused. And when the PREFIX is
                # what overflows -- the inventory is allowed to grow into
                # the window's slack, up to ASVS_INVENTORY_WINDOW_FRACTION of
                # the whole window -- halving the files changes nothing, so both
                # fail identically and the batch is lost whole.
                #
                # Now: re-measure after every split, and when splitting cannot
                # help, drop context before dropping code. The order of
                # sacrifice is deliberate -- the code is what we were asked to
                # audit; the inventory is there to help it reason about the
                # files it cannot see.
                #
                #   1. fits                   -> send it
                #   2. >1 file, prefix fits   -> halve and recurse
                #   3. prefix alone overflows -> slim prefix: the system
                #      or down to one file       prompt alone, no inventory,
                #                                logged
                #   4. one file, still over   -> truncate it to fit and tell
                #                                the model where it was cut
                #
                # Step 4 is a real loss of coverage, so it logs WARN rather
                # than passing quietly: a file big enough to need it is
                # exactly the kind that hides things.
                _trunc_note = (
                    "\n```\n\n[TRUNCATED: this file was cut to fit the context "
                    "window. Everything after this point was NOT analysed. Do "
                    "not conclude a control is absent from what you cannot see "
                    "here -- say INCONCLUSIVE and name this file.]\n")

                def _count_prompt(prefix, user):
                    return est_msg_tokens(
                        [{"role": "user", "content": prefix + "\n\n" + user}],
                        HEAVY["provider"], HEAVY["model"])

                async def _heavy_once(user, prefix, label, count):
                    """One call. A failure yields a sentinel, not an exception:
                    the surviving siblings still produce output and the
                    post-gather filter strips these out."""
                    try:
                        resp, _ = await call_llm(
                            provider=HEAVY["provider"], model=HEAVY["model"],
                            messages=[{"role": "user", "content": user}],
                            parameters=HEAVY["params"],
                            timeout=HEAVY["timeout"],
                            cache_prefix=prefix, **_stream_kw(HEAVY))
                        print(f"{_hlog} batch {label} complete ({count} tokens)", flush=True)
                        return resp
                    except Exception as e:
                        print(f"{_hlog} batch {label} FAILED: {e}", flush=True)
                        return f"[Analysis failed for batch {label}: {str(e)[:200]}]"

                async def _heavy_send(items, prefix, label, precount=None, slim_ok=True):
                    user = user_template + "".join(v for _, v in items)
                    count = precount if precount is not None else _count_prompt(prefix, user)
                    if count <= limit:
                        return await _heavy_once(user, prefix, label, count)

                    prefix_cost = est_msg_tokens(
                        [{"role": "user", "content": prefix}],
                        HEAVY["provider"], HEAVY["model"])

                    # Splitting only helps while the prefix still leaves room
                    # for some code.
                    if len(items) > 1 and prefix_cost < limit:
                        mid = len(items) // 2
                        parts = []
                        for suffix, half in (("a", items[:mid]), ("b", items[mid:])):
                            parts.append(await _heavy_send(half, prefix, label + suffix))
                        # Sentinels go LAST. The post-gather filter drops a
                        # result that startswith("[Analysis failed"), so a
                        # failed first half used to take its working sibling
                        # down with it. Keep the sentinel text -- a lost half
                        # is not a half that found nothing -- but behind the
                        # analysis, where the filter cannot mistake it for the
                        # whole batch.
                        good = [p for p in parts if not p.startswith("[Analysis failed")]
                        bad = [p for p in parts if p.startswith("[Analysis failed")]
                        if not good:
                            return parts[0]
                        return "\n\n---\n\n".join(good + bad)

                    if slim_ok and prefix != analysis_system_prompt:
                        print(f"{_hlog} batch {label}: {count} tokens over the "
                              f"{limit} ceiling with the prefix alone at "
                              f"{prefix_cost}; re-sending without the "
                              f"inventory", flush=True)
                        return await _heavy_send(items, analysis_system_prompt, label,
                                                 slim_ok=False)

                    # One file, slimmest prefix, still over. Cut the file.
                    key, entry = items[0]
                    room = max(1024, limit - prefix_cost - user_template_tokens - 512)
                    kept = entry
                    for _ in range(12):
                        trial = user_template + kept + _trunc_note
                        if _count_prompt(prefix, trial) <= limit:
                            break
                        # Convert the budget to characters through this file's
                        # own measured density, then shrink 15% per round. A
                        # ratio is an estimate; the loop is what makes it true.
                        _tok = max(1, est_tokens(kept, HEAVY["provider"], HEAVY["model"]))
                        target = int(room * (len(kept) / _tok) * 0.85)
                        kept = kept[:max(512, min(len(kept) - 1, target))]
                    print(f"{_hlog} batch {label}: WARN {key} truncated to "
                          f"{len(kept)} of {len(entry)} chars to fit; the rest "
                          f"was NOT analysed", flush=True)
                    user = user_template + kept + _trunc_note
                    return await _heavy_once(user, prefix, label,
                                             _count_prompt(prefix, user))

                combined = await _heavy_send(list(batch.items()), heavy_cache_prefix,
                                             str(i + 1), precount=msg_tokens)

                # Do not cache a failure. The old oversize path wrote whatever
                # it got -- sentinels included -- so a half-failed batch stayed
                # failed for every resumed run that hit the same cache key,
                # and no retry could ever reach it.
                if "[Analysis failed" in combined:
                    print(f"{_hlog} batch {i+1}: not cached (a sub-call failed)", flush=True)
                else:
                    analysis_cache_ns.set(cache_key, combined)
                return combined

        analysis_results_raw = await asyncio.gather(*[
            analyze_batch(i, batch)
            for i, batch in enumerate(opus_batches)
        ])

        attempted = len(opus_batches)

        # =============================================================
        # RETRY THE BATCHES THAT FAILED
        # =============================================================
        # Same backstop as asvs_bundle; see the note there. A batch that
        # raises becomes a "[Analysis failed ...]" sentinel and is filtered
        # out below, so a single transient provider error costs the section
        # its coverage -- and llm_service's backoff budget only opens for
        # errors its classifier recognises. Run 07aacba lost twelve ASVS
        # requirements to one it did not:
        #   litellm.InternalServerError: OpenAIException - Connection error.
        #
        # Only failed indices are retried; failures are never cached, so the
        # retry re-runs, while analyze_batch's cache check keeps successful
        # siblings from being re-sent.
        _batch_retries = int(os.environ.get("ASVS_BATCH_RETRIES", "2"))
        _TERMINAL_SENTINEL = (
            "contextwindowexceeded", "context_window_exceeded",
            "authenticationerror", "badrequesterror", "notfounderror",
            "permissiondenied", "invalid api key", "invalid_api_key",
        )

        def _is_retryable(sentinel):
            _s = (sentinel or "").lower()
            return not any(_t in _s for _t in _TERMINAL_SENTINEL)

        if _batch_retries > 0:
            _res = list(analysis_results_raw)
            for _round in range(1, _batch_retries + 1):
                _todo = [i for i, r in enumerate(_res)
                         if (not r or r.startswith("[Analysis failed"))
                         and _is_retryable(r)]
                if not _todo:
                    break
                _delay = min(60.0, 5.0 * (2 ** (_round - 1)))
                print(f"  retrying {len(_todo)} of {attempted} failed "
                      f"batch(es) after {_delay:.0f}s "
                      f"(round {_round}/{_batch_retries})", flush=True)
                await asyncio.sleep(_delay)
                _again = await asyncio.gather(*[
                    analyze_batch(i, opus_batches[i]) for i in _todo])
                _won = 0
                for _i, _r in zip(_todo, _again):
                    if _r and not _r.startswith("[Analysis failed"):
                        _res[_i] = _r
                        _won += 1
                print(f"  retry round {_round} recovered {_won} of "
                      f"{len(_todo)}", flush=True)
            _skipped = [i for i, r in enumerate(_res)
                        if r and r.startswith("[Analysis failed")
                        and not _is_retryable(r)]
            if _skipped:
                print(f"  {len(_skipped)} batch(es) failed terminally and "
                      f"were not retried", flush=True)
            analysis_results_raw = _res

        analysis_results = [r for r in analysis_results_raw
                            if r and not r.startswith("[Analysis failed")]
        failed_batches = attempted - len(analysis_results)
        print(f"  Analysis complete: {len(analysis_results)} results", flush=True)

        if not analysis_results:
            if not opus_batches:
                return {"outputText": "Not applicable: no relevant files found for this ASVS requirement."}
            return {"outputText": "Error: All analysis batches failed. No results to report."}

        # PARTIAL-FAILURE GUARDRAIL. Some but not all batches failed -- typically
        # a HEAVY-tier timeout. The failed batches are filtered out above, so the
        # surviving analysis covers only a SUBSET of files. Without surfacing
        # this, a timed-out batch silently vanishes and the section's
        # zero-findings result (which triggers the T7 short-circuit below)
        # reports un-analyzed code as verified-clean. Prepend a loud marker so
        # the section is visibly INCOMPLETE and the zero-findings path can't
        # mistake a timeout for a clean audit.
        incomplete_prefix = ""
        if failed_batches > 0:
            print(
                f"  WARNING: {failed_batches}/{attempted} analysis batches "
                f"FAILED (likely timeout); section coverage is PARTIAL",
                flush=True,
            )
            incomplete_prefix = (
                f"> **⚠️ ANALYSIS INCOMPLETE — {failed_batches} of {attempted} "
                f"analysis batches failed (likely HEAVY-tier timeout).**\n"
                f"> The files in the failed batch(es) were NOT analyzed. A "
                f"result of \"no findings\" may reflect un-analyzed code, not "
                f"verified-clean code. Re-run before treating as audited.\n\n"
            )

        # =============================================================
        # Step 5: Consolidation [T8 — lazy rounds]
        # =============================================================
        if len(analysis_results) == 1:
            consolidated_analysis = analysis_results[0]
            print(f"\n=== Step 5: Consolidation skipped (1 result) ===", flush=True)
        elif len(analysis_results) <= 4:
            # T8: skip the multi-round loop for small batch counts
            print(f"\n=== Step 5: Single-pass consolidation ({len(analysis_results)} results) ===", flush=True)
            consolidated_analysis = await _single_pass_consolidate(
                analysis_results, asvs, asvs_description, SYNTHESIS_TIER,
            )
        else:
            print(f"\n=== Step 5: Multi-round consolidation ({len(analysis_results)} results) ===", flush=True)
            consolidated_analysis = await _multi_round_consolidate(
                analysis_results, asvs, asvs_description, SYNTHESIS_TIER,
                SYNTHESIS_CONTEXT,
            )

        # Prepend the incomplete-analysis marker (if any) so it rides through
        # formatting and prevents a partial-failure section from being emitted
        # as a clean zero-findings result by the T7 short-circuit below.
        consolidated_analysis = incomplete_prefix + consolidated_analysis

        # =============================================================
        # Step 6: Format report (or short-circuit on zero findings) [T7]
        # =============================================================
        print("\n=== Step 6: Formatting report ===", flush=True)

        findings_count = _count_findings(consolidated_analysis)
        total_findings = sum(findings_count.values())
        file_list = "\n".join([f"- `{p}` (relevance: {relevance_scores.get(p, '?')})" for p in sorted_relevant])

        if total_findings == 0 and not incomplete_prefix:
            # T7: skip the Sonnet format call entirely for empty sections.
            # Guarded by `not incomplete_prefix`: a partial-failure section must
            # NOT be emitted with the clean zero-findings template.
            print("  No findings detected — using template (T7 short-circuit)", flush=True)
            final_report = _zero_findings_template(
                asvs, asvs_description, repo_name, audit_date,
                len(relevant_files), len(filtered_files), skipped_count, file_list,
            )
        else:
            format_prompt = f"""You are formatting a security audit report into clean, professional markdown.

ASVS Requirement: {asvs}
{asvs_description}

## Formatting Requirements

Format the analysis below into the following structure. Preserve ALL specific findings, code references,
line numbers, and technical details exactly as provided. Do not add, remove, or modify any findings.

Required structure:
1. **Executive Summary** — with these EXACT metadata values (do NOT invent names):
   - **Repository:** {repo_name}
   - **Audit Date:** {audit_date}
   - **Auditor:** Tooling Agents
   - **ASVS Requirement:** ASVS {asvs}
   - **Description:** {_short_asvs_summary(asvs_description)}
   - Files analyzed: {len(relevant_files)} relevant out of {len(filtered_files)} total, {skipped_count} skipped
   - Finding counts table
2. **Security Controls Inventory** — each control with location, purpose, coverage status
3. **Critical File Review** — tables for key files showing all security-sensitive functions reviewed
4. **Findings** — grouped by severity (Critical → High → Medium → Low), each with:
   - ID using one of: `ASVS-{asvs.replace('.', '')}-CRIT-NNN`, `ASVS-{asvs.replace('.', '')}-HIGH-NNN`, `ASVS-{asvs.replace('.', '')}-MED-NNN`, or `ASVS-{asvs.replace('.', '')}-LOW-NNN` (preserve the severity token from the source analysis exactly — do NOT downgrade Critical to High during formatting)
   - Location with file, function, line numbers
   - Related functions checked
   - Description, vulnerable code, data flow, PoC, impact, remediation
5. **Positive Security Patterns** — what's done well, each with a `file:line` reference to the specific code
6. **Architecture Observations**
7. **Recommendations Summary** — Immediate/Short-term/Long-term
8. **Appendix: Files Analyzed** — collapsible list

Finding counts detected: Critical={findings_count['Critical']}, High={findings_count['High']}, Medium={findings_count['Medium']}, Low={findings_count['Low']}

## Files Analyzed
{file_list}

## Analysis to Format

{consolidated_analysis}"""

            format_messages = [{"role": "user", "content": format_prompt}]
            format_tokens = est_msg_tokens(format_messages, SYNTHESIS["provider"], SYNTHESIS["model"])
            sonnet_limit = input_budget(SYNTHESIS) or int(SYNTHESIS_CONTEXT * 0.80)

            print(f"  Format prompt: {format_tokens} tokens (limit: {sonnet_limit})", flush=True)

            if format_tokens <= sonnet_limit:
                final_report = consolidated_analysis  # default if formatting fails
                # Retries handled centrally. On exhaustion final_report
                # stays as the raw consolidated_analysis from above —
                # less polished but content-complete.
                try:
                    final_report, _ = await call_llm(
                        provider=SYNTHESIS["provider"], model=SYNTHESIS["model"],
                        messages=format_messages, parameters=SYNTHESIS["params"],
                        timeout=SYNTHESIS["timeout"], **_stream_kw(SYNTHESIS))
                except Exception as e:
                    print(f"  Formatting failed, using raw analysis: {e}", flush=True)
            else:
                print(f"  Format prompt too large, using header + raw", flush=True)
                final_report = _fallback_header(
                    asvs, asvs_description, repo_name, audit_date,
                    len(relevant_files), len(filtered_files), skipped_count,
                    len(opus_batches), findings_count,
                ) + consolidated_analysis + _fallback_appendix(len(relevant_files), file_list)

        print(f"\n=== Done: {len(final_report)} chars ===", flush=True)
        return {"outputText": final_report}

    finally:
        await http_client.aclose()
