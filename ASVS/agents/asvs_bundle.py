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

# asvs_bundle
#
# Audits multiple ASVS requirements against a SHARED file scope in a single
# Opus deep-analysis call, instead of N independent calls (one per section)
# all re-reading the same code.
#
# This is the T4 win from optimization-plan.md. When discovery groups
# sections into a "pass" sharing the same files, calling this agent once
# replaces N separate asvs_audit calls.
#
# Returns a JSON envelope:
#   {
#     "mode": "bundled",
#     "asvs_sections": ["5.1.1", "5.1.2", ...],
#     "per_section": {
#       "5.1.1": {
#         "report": "<markdown>",
#         "findings": {"Critical": N, "High": N, "Medium": N, "Low": N},
#         "files_analyzed": N, "files_total": N, "files_skipped": N
#       },
#       ...
#     },
#     "raw_consolidated": "<full markdown before splitting>"
#   }
#
# The orchestrator splits per_section[*].report into individual files for
# pushing to GitHub, while asvs_consolidate still sees one report per
# section as before.
#
# Optimizations applied within this agent (cross-ref optimization-plan.md):
#   T2 — heavy_semaphore raised from 2 to 4 (env-overridable)
#   T5 — inventory cache keyed by file-set hash, not by ASVS section
#   T8 — single-pass consolidation when ≤4 batch results
#   T9 — Step 2 (relevance) uses Haiku 4.5 instead of Sonnet
#
# Input:
#   {
#     "namespaces": ["files:owner/repo"],
#     "asvs_sections": ["5.1.1", "5.1.2", "5.1.3"],   # required, must be a list
#     "includeFiles": ["src/auth/**", ...],            # optional
#     "domainContext": "...",                          # optional
#     "severityThreshold": "MEDIUM",                   # optional
#     "falsePositiveGuidance": ["..."]                 # optional
#   }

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
            counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}

            # Primary: count Finding IDs and classify each by its severity token
            finding_ids = re.findall(
                r'ASVS-\d+-(CRIT(?:ICAL)?|HIGH|MED(?:IUM)?|LOW|INFO(?:RMATIONAL)?)-\d+',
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
                elif token_upper.startswith("INFO"):
                    counts["Info"] += 1

            if sum(counts.values()) > 0:
                return counts

            # Fallback 1: severity headings at any heading depth, with or without brackets
            for sev_name, key in [("critical", "Critical"), ("high", "High"),
                                   ("medium", "Medium"), ("low", "Low"),
                                   ("info", "Info"), ("informational", "Info")]:
                pattern = rf'(?im)^#{{1,6}}\s*\[?\s*{sev_name}\s*\]?\s*$'
                counts[key] += len(re.findall(pattern, content))

            if sum(counts.values()) > 0:
                return counts

            # Fallback 2: inline **Severity**: X lines
            counts["Critical"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*Critical', content, re.IGNORECASE))
            counts["High"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*High', content, re.IGNORECASE))
            counts["Medium"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*Medium', content, re.IGNORECASE))
            counts["Low"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*Low', content, re.IGNORECASE))
            counts["Info"] += len(re.findall(r'\*\*Severity:?\*\*:?\s*Info(?:rmational)?', content, re.IGNORECASE))
            return counts

        # A section heading: any `#` depth or **bold**, optional "Section " or
        # "ASVS-", the id, optional trailing punctuation. Shared by the
        # splitter and the missing-section recovery so both agree on what
        # counts as a heading. run() imports re itself further down, which
        # makes re local to run() throughout: without this import, compiling
        # here raises UnboundLocalError and every bundle fails at startup.
        import re
        _SECTION_HEADING_RE = re.compile(
            r'''(?mx)
            ^\s{0,3}                          # up to 3 spaces of indent
            (?:\#{1,6}\s*|\*{1,2}\s*)?        # optional #.. heading or ** bold
            (?:Section\s+)?                   # optional "Section "
            (?:ASVS[-\s])?                    # optional "ASVS-" / "ASVS "
            (?P<id>\d+(?:\.\d+){0,3})         # the requirement id
            \*{0,2}                           # optional closing **
            \s*[:.\)\-–]?                     # optional trailing punctuation
            [^\n]*$                           # remainder of the heading line
            '''
        )

        def _headed_ids(text, wanted):
            """The ids in `wanted` that have a heading line in `text`."""
            wanted = set(wanted)
            return {m.group("id") for m in _SECTION_HEADING_RE.finditer(text or "")
                    if m.group("id") in wanted}

        def _split_bundled_output(consolidated_analysis, asvs_sections, asvs_descriptions,
                                  repo_name, audit_date, n_relevant, n_total, skipped):
            """Split bundled Opus output into per-section reports.

            Opus is instructed to produce `## ASVS-{section}:` headers per section.
            We split on those, attach the cross-cutting tail to each section's report,
            and produce a fully-formed markdown report per section.
            """
            import re

            per_section = {}

            tail_match = re.search(
                r'(##\s*Cross-cutting Architecture Observations[\s\S]*)',
                consolidated_analysis,
            )
            cross_cutting_tail = tail_match.group(1) if tail_match else ""
            body = consolidated_analysis
            if tail_match:
                body = consolidated_analysis[:tail_match.start()]

            # Tolerant section splitter.
            #
            # HISTORY: this used to be a single strict regex requiring literal
            # `## ASVS-{id}:` headers:
            #     r'##\s*ASVS-(\d+(?:\.\d+)*)[:\s][^\n]*\n([\s\S]*?)(?=##\s*ASVS-\d|\Z)'
            # Opus emits that form reliably; self-hosted models (notably
            # qwen3.8-27b under thinking) do NOT. They write `### 8.3.1`,
            # `**ASVS-8.3.1**`, `Section 8.3.1`, or a bare `8.3.1:` — or drop
            # the header entirely. Any deviation made the section vanish from
            # the match set and get emitted as an empty "may not be applicable"
            # report, which reads as CLEAN: the worst possible false negative.
            # Confirmed on run 3ba11e7 (L1): sections 8.3.1 and 12.2.2 both
            # silently emptied; 12.2.2 was a real finding in the Opus baseline.
            #
            # The greedy `[\s\S]*?(?=##ASVS|\Z)` body of the old regex also
            # meant a missing header for section N folded N's content into
            # N-1's block, so the LAST section in a bundle was the usual
            # casualty and the content was misattributed rather than lost.
            #
            # NEW BEHAVIOUR: locate each requested section id under any
            # heading-like line (any `#` depth, optional `**`bold, optional
            # `Section ` / `ASVS-` decoration, optional trailing punctuation),
            # take the body up to the next such heading. A section id that
            # appears ONLY mid-sentence (no heading at all) is genuinely
            # unrecoverable by splitting; that section is marked FAILED — loud,
            # not "not applicable" — and the raw consolidated text is attached
            # to its report for troubleshooting. The run continues.
            #
            # We match only ids in `asvs_sections` (never invent sections) and
            # keep the FIRST heading occurrence of each id (later mentions are
            # usually cross-references).
            _heading_re = _SECTION_HEADING_RE
            _wanted = set(asvs_sections)
            _marks = []
            for _m in _heading_re.finditer(body):
                _sid = _m.group("id")
                if _sid in _wanted:
                    _marks.append((_m.start(), _sid))

            found_sections = {}
            for _idx, (_pos, _sid) in enumerate(_marks):
                _end = _marks[_idx + 1][0] if _idx + 1 < len(_marks) else len(body)
                if _sid not in found_sections:      # keep first occurrence
                    found_sections[_sid] = body[_pos:_end]

            _bundle_label = asvs_sections[0] if asvs_sections else "?"
            # THE CROSS-CUTTING TAIL, ONCE. It is the bundle's, not any one
            # section's, and it used to be appended to all six section
            # reports: the relevance filter read it six times, extraction
            # turned whatever it said into six copies of the same findings,
            # and deduplication then removed five. It now goes on one report
            # -- the first section with findings, else the first section --
            # and the others say where it is. ASVS_BUNDLE_TAIL=all restores
            # a copy on every report.
            _tail_once = (os.environ.get("ASVS_BUNDLE_TAIL") or "once").strip().lower() != "all"
            _tail_home = None
            if _tail_once and cross_cutting_tail:
                for _sid in asvs_sections:
                    _b = found_sections.get(_sid)
                    if _b is not None and sum(_count_findings(_b).values()) > 0:
                        _tail_home = _sid
                        break
                if _tail_home is None:
                    _tail_home = next((s for s in asvs_sections if s in found_sections),
                                      asvs_sections[0] if asvs_sections else None)
            for sid in asvs_sections:
                section_body = found_sections.get(sid)
                if section_body is None:
                    # Unrecoverable: no heading anywhere carried this id. Do NOT
                    # emit a clean-looking "not applicable" report — that is the
                    # false-negative we are fixing. Mark FAILED loudly and dump
                    # the raw consolidated analysis so the miss can be triaged.
                    print(
                        f"[bundle {_bundle_label}] ERROR: section {sid} not found "
                        f"under any heading in the consolidated analysis — the model "
                        f"did not emit a locatable header for it. Marking FAILED and "
                        f"attaching raw output for review.",
                        flush=True,
                    )
                    # The raw analysis is markdown full of ```-fenced code, so
                    # a bare ``` wrapper closes at the first inner fence and the
                    # remainder leaks out as markdown. On the 2026-11-05 run one
                    # mismatched fence put 638 lines of consolidated.md -- the
                    # compliance table, the coverage caveat and the review
                    # disclaimer -- inside a code block. Use a fence longer than
                    # the longest run in the payload.
                    _runs = re.findall(r"`+", consolidated_analysis or "")
                    _fence = "`" * max(3, (max((len(r) for r in _runs),
                                               default=0) + 1))
                    section_body = (
                        f"## ASVS-{sid}\n\n"
                        f"> **⚠️ SECTION PARSE FAILED — DO NOT READ AS CLEAN.**\n"
                        f">\n"
                        f"> The bundled analysis did not produce a locatable "
                        f"`## ASVS-{sid}:` header (or any heading carrying this id), "
                        f"so this section could not be extracted from the model "
                        f"output. This is a parsing/formatting failure, **not** a "
                        f"determination that the requirement is satisfied or "
                        f"inapplicable. The raw consolidated analysis for the whole "
                        f"bundle is included below for manual review.\n\n"
                        f"> Findings are reported as 0 for this section because "
                        f"none could be attributed to it. The dump below contains "
                        f"the whole bundle's findings; they belong to the other "
                        f"sections.\n\n"
                        f"<details><summary>Raw consolidated analysis (unsplit)</summary>\n\n"
                        f"{_fence}\n{consolidated_analysis}\n{_fence}\n\n"
                        f"</details>\n"
                    )
                    # A parse-failed section has NO findings of its own. Counting
                    # the embedded dump charges it every finding in the bundle:
                    # on the 2026-11-10 runs the six bundles with a parse failure
                    # reported a median of 24 findings against a median of 2 for
                    # the 112 clean ones -- three or four copies of a real total
                    # of two or three, in the section report and in the bundle's
                    # own log line.
                    findings_count = {"Critical": 0, "High": 0, "Medium": 0,
                                      "Low": 0, "Info": 0}
                else:
                    findings_count = _count_findings(section_body)
                if not _tail_once or not cross_cutting_tail or sid == _tail_home:
                    _tail = cross_cutting_tail
                else:
                    _tail = (f"*The cross-cutting observations for this bundle "
                             f"({', '.join(asvs_sections)}) are in the report for "
                             f"ASVS {_tail_home}.*")
                report = _format_section_report(
                    sid, asvs_descriptions.get(sid, f"ASVS Requirement {sid}"),
                    repo_name, audit_date, n_relevant, n_total, skipped,
                    findings_count, section_body, _tail,
                )
                per_section[sid] = {
                    "report": report,
                    "findings": findings_count,
                    "files_analyzed": n_relevant,
                    "files_total": n_total,
                    "files_skipped": skipped,
                }

            return per_section

        def _format_section_report(asvs, asvs_description, repo_name, audit_date,
                                   n_relevant, n_total, skipped,
                                   findings_count, body, cross_cutting_tail):
            return f"""# Security Audit Report: ASVS {asvs}

## Executive Summary

| Field | Value |
|-------|-------|
| **Repository** | {repo_name} |
| **Audit Date** | {audit_date} |
| **Auditor** | Tooling Agents (bundled-pass mode) |
| **ASVS Requirement** | ASVS {asvs} |
| **Files Analyzed** | {n_relevant} relevant / {n_total} total |
| **Files Skipped** | {skipped} |

**Requirement description:** {_short_asvs_summary(asvs_description)}

### Findings Overview

| Severity | Count |
|----------|-------|
| 🔴 Critical | {findings_count['Critical']} |
| 🟠 High | {findings_count['High']} |
| 🟡 Medium | {findings_count['Medium']} |
| 🟢 Low | {findings_count['Low']} |

---

{body}

{cross_cutting_tail}
        """

        def _empty_section_report(asvs, asvs_description, repo_name, audit_date,
                                  n_relevant, n_total, skipped):
            return f"""# Security Audit Report: ASVS {asvs}

## Executive Summary

| Field | Value |
|-------|-------|
| **Repository** | {repo_name} |
| **Audit Date** | {audit_date} |
| **Auditor** | Tooling Agents (bundled-pass mode) |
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

No relevant files found for ASVS requirement {asvs} within the audited scope.
        """

        def _code_merge(results, asvs_sections, log):
            """Merge batch results by section in code, or return None.

            Each HEAVY batch already writes one `## ASVS-<id>:` section per
            requirement. Merging them used to be a SYNTHESIS_TIER call (HEAVY by
            default) that read every batch result and wrote all of it out again:
            on a 1,000-file Java project 43 of 59 bundles made that call, each
            writing up to 16,000 tokens on the slowest model in the fleet, to
            produce text that consolidation then re-read and re-extracted.

            Here each section's text from every batch goes under one heading,
            grouped by subsection (findings, controls, positive patterns), with
            finding ids renumbered so two batches' ASVS-512-MED-001 do not
            collide. Nothing is rewritten, so nothing is lost to an output limit.

            What this gives up is the merge model's judgment across batches:
            removing a finding another batch shows a control for, and evening
            out severities. Deduplication still happens in consolidation, and
            the relevance filter still triages every finding.

            Returns None, so the caller merges with the model as before, when a
            batch discusses a section without a heading for it: text the
            splitter cannot place would be lost.
            """
            wanted = list(asvs_sections)
            tail_re = re.compile(r'##\s*Cross-cutting Architecture Observations')
            sub_re = re.compile(
                r'(?im)^\s{0,3}#{2,5}\s*(?:\*\*)?\s*'
                r'(Findings|Security Controls Inventory|Positive Patterns)\b[^\n]*$')
            per_batch = []
            tails = []
            for bi, res in enumerate(results):
                m = tail_re.search(res or "")
                body = res[:m.start()] if m else (res or "")
                if m:
                    tails.append(res[m.start():].strip())
                marks = []
                seen = set()
                for hm in _SECTION_HEADING_RE.finditer(body):
                    sid = hm.group("id")
                    if sid in wanted and sid not in seen:
                        seen.add(sid)
                        marks.append((hm.start(), hm.end(), sid))
                # Any heading line of a wanted id ends a section, as in the
                # splitter: later mentions of an id already seen still bound it.
                bounds = sorted(hm.start() for hm in _SECTION_HEADING_RE.finditer(body)
                                if hm.group("id") in wanted)
                if not marks and body.strip():
                    log(f"code merge: batch {bi + 1} has no section headings; "
                        f"merging with the model instead")
                    return None
                parts = {}
                for start, hend, sid in marks:
                    nxt = [b for b in bounds if b > start]
                    end = nxt[0] if nxt else len(body)
                    parts[sid] = (body[start:hend].strip(), body[hend:end])
                # Text above the first heading belongs to no section. If it
                # discusses a section this batch gave no heading, it would be
                # dropped here, so let the model merge instead. A mention
                # inside another section's text stays with that text.
                preamble = body[:marks[0][0]] if marks else body
                lost = [sid for sid in wanted if sid not in parts
                        and re.search(r'(?<![\d.])' + re.escape(sid) + r'(?![\d])', preamble)]
                if lost:
                    log(f"code merge: batch {bi + 1} discusses {', '.join(lost)} without a "
                        f"heading; merging with the model instead")
                    return None
                per_batch.append(parts)

            def _renumber(text, bi, counters, mapping):
                def sub(m):
                    old = m.group(0)
                    key = (bi, old.upper())
                    if key not in mapping:
                        sec, sev = m.group(1), m.group(2).upper()
                        counters[(sec, sev)] = counters.get((sec, sev), 0) + 1
                        mapping[key] = f"ASVS-{sec}-{sev}-{counters[(sec, sev)]:03d}"
                    return mapping[key]
                return re.sub(r'ASVS-(\d+)-(CRIT(?:ICAL)?|HIGH|MED(?:IUM)?|LOW|INFO(?:RMATIONAL)?)-\d+',
                              sub, text, flags=re.IGNORECASE)

            def _trivial(text):
                t = " ".join(text.split())
                return len(t) < 240 and re.search(
                    r'no findings|no applicable controls|none (?:identified|found|detected)|'
                    r'no positive patterns|not applicable', t, re.I) is not None

            _VERDICT_RE = re.compile(r"\*\*Verdict:\*\*\s*(N/A|INCONCLUSIVE|[A-Za-z]+)(?:\s*--\s*(.*))?")
            _VERDICT_RANK = {"fail": 0, "partial": 1, "inconclusive": 2, "pass": 3, "n/a": 4}

            def _collapse_verdicts(items):
                """One verdict for the section from every batch's: the worst
                one, its reason, a count of each, and the other batches'
                reasons for anything short of a pass (up to ten). None when
                an item is not just a verdict line (prose answers), so that
                text is kept as before."""
                found, marker = [], False
                for bi, t in items:
                    body = t.replace("<!-- asvs-json v1 -->", "").strip()
                    marker = marker or "<!-- asvs-json v1 -->" in t
                    m = _VERDICT_RE.match(body)
                    if not m or "\n\n" in body[m.end():].strip():
                        return None
                    v = m.group(1)
                    found.append((_VERDICT_RANK.get(v.lower(), 2), v, " ".join((m.group(2) or "").split()), bi))
                found.sort(key=lambda x: (x[0], x[3]))
                worst = found[0]
                counts = {}
                for _r, v, _why, _bi in found:
                    counts[v] = counts.get(v, 0) + 1
                lines = (["<!-- asvs-json v1 -->", ""] if marker else []) + [
                    f"**Verdict:** {worst[1]}" + (f" -- {worst[2]}" if worst[2] else ""), "",
                    f"*Across {len(found)} analysis batches: "
                    + ", ".join(f"{v} {c}" for v, c in sorted(counts.items(),
                                key=lambda kv: _VERDICT_RANK.get(kv[0].lower(), 2))) + ".*"]
                others, seen = [], {worst[2]}
                for r, v, why, bi in found[1:]:
                    if r >= 3 or not why or why in seen:
                        continue
                    seen.add(why)
                    others.append(f"- batch {bi + 1}, {v}: {why[:300]}")
                    if len(others) >= 10:
                        break
                if others:
                    lines += ["", "Other batches short of a pass:"] + others
                return "\n".join(lines)

            def _collapse_bullets(items, cap=40):
                """Every batch's bullet list as one list without repeats,
                capped. None when an item has text that is not a bullet."""
                seen, out_lines = set(), []
                for _bi, t in items:
                    for line in t.splitlines():
                        s = line.strip()
                        if not s:
                            continue
                        if not s.startswith(("- ", "* ")):
                            if _trivial(s):
                                continue
                            return None
                        k = " ".join(s.lower().split())
                        if k not in seen:
                            seen.add(k)
                            out_lines.append(s)
                if not out_lines:
                    return None
                # A withdrawn finding is part of the record, not one more
                # pattern to trim.
                out_lines.sort(key=lambda s: "**Withdrawn after source check**" not in s)
                cap = max(cap, sum("**Withdrawn after source check**" in s for s in out_lines))
                extra = len(out_lines) - cap
                return "\n".join(out_lines[:cap] + ([f"- ... and {extra} more, from other batches"]
                                                    if extra > 0 else []))

            out = []
            counters, mapping = {}, {}
            n = len(results)
            for sid in wanted:
                have = [(bi, p[sid]) for bi, p in enumerate(per_batch) if sid in p]
                if not have:
                    continue   # no batch headed it: the missing-section steps below handle it
                heading = have[0][1][0]
                if not heading.lstrip().startswith("#"):
                    heading = f"## ASVS-{sid}: " + re.sub(r'^[\s*#]*', '', heading)
                groups = {"pre": [], "Findings": [], "Security Controls Inventory": [],
                          "Positive Patterns": []}
                titles = {}
                for bi, (_h, text) in have:
                    text = _renumber(text, bi, counters, mapping)
                    subs = list(sub_re.finditer(text))
                    if not subs:
                        groups["pre"].append((bi, text.strip()))
                        continue
                    if text[:subs[0].start()].strip():
                        groups["pre"].append((bi, text[:subs[0].start()].strip()))
                    for si, sm in enumerate(subs):
                        kind = {"findings": "Findings",
                                "security controls inventory": "Security Controls Inventory",
                                "positive patterns": "Positive Patterns"}[sm.group(1).lower()]
                        end = subs[si + 1].start() if si + 1 < len(subs) else len(text)
                        titles.setdefault(kind, sm.group(0).strip())
                        groups[kind].append((bi, text[sm.end():end].strip()))
                block = [heading, ""]
                for kind in ("pre", "Findings", "Security Controls Inventory", "Positive Patterns"):
                    items = [(bi, t) for bi, t in groups[kind] if t]
                    if not items:
                        continue
                    _all_items = items
                    real = [(bi, t) for bi, t in items if not _trivial(t)]
                    items = real or items[:1]
                    # Verdicts and inventories are repeated by every batch.
                    # Copied as they come, a bundle of many batches made one
                    # section's report enormous: on vllm-project/vllm
                    # (2026-12-03) bundles of up to 1,098 batches wrote
                    # reports of 0.56-1.8 MB per section, and the relevance
                    # filter could not send them to a 97k-token model.
                    # Findings stay as written; these collapse.
                    if kind == "pre" and len(_all_items) > 1:
                        _col = _collapse_verdicts(_all_items)
                        if _col is not None:
                            block += [_col, ""]
                            continue
                    if kind in ("Security Controls Inventory", "Positive Patterns") and len(items) > 1:
                        _col = _collapse_bullets(items)
                        if _col is not None:
                            block += [titles.get(kind, f"### {kind} for {sid}"), "", _col, ""]
                            continue
                    if kind != "pre":
                        block += [titles.get(kind, f"### {kind} for {sid}"), ""]
                    for bi, t in items:
                        if len(items) > 1 or n > 1:
                            block.append(f"<!-- from analysis batch {bi + 1} of {n} -->")
                        block += [t, ""]
                out.append("\n".join(block).rstrip() + "\n")
            if tails:
                # The cross-cutting tail of every batch, as one list per
                # heading without repeats (capped), when the tails are the
                # canonical bullet lists; prose tails are joined as before.
                _tail_heads = {}
                _tail_ok = True
                for t in tails:
                    cur = None
                    for line in t.splitlines():
                        s = line.strip()
                        if not s:
                            continue
                        if s.startswith("## "):
                            cur = s
                            _tail_heads.setdefault(cur, [])
                        elif cur and s.startswith(("- ", "* ")):
                            if s not in _tail_heads[cur]:
                                _tail_heads[cur].append(s)
                        elif cur and s.lower().rstrip(".") == "none":
                            continue
                        else:
                            _tail_ok = False
                if _tail_ok and _tail_heads:
                    _tparts = []
                    for h, lines_ in _tail_heads.items():
                        extra = len(lines_) - 40
                        body = "\n".join(lines_[:40] + ([f"- ... and {extra} more, from other batches"]
                                                        if extra > 0 else [])) or "None."
                        _tparts.append(f"{h}\n\n{body}")
                    out.append("\n\n".join(_tparts))
                else:
                    first = tails[0]
                    rest = [re.sub(r'^##\s*Cross-cutting Architecture Observations[^\n]*\n?', '', t)
                            for t in tails[1:]]
                    out.append("\n\n".join([first] + [r.strip() for r in rest if r.strip()]))
            return "\n\n".join(out)

        # =============================================================
        # COMPACT HEAVY OUTPUT (ASVS_HEAVY_OUTPUT=json)
        # =============================================================
        # In prose mode HEAVY writes every requirement as a full markdown
        # section -- three subsection headings, a findings narrative, a
        # controls inventory and positive patterns -- even when there is
        # nothing to report, and writing is where HEAVY time goes: on
        # a 1,000-file Java project 52% of what the 136 HEAVY calls wrote
        # was answer, 48% reasoning. In JSON mode a requirement with nothing
        # to report is one short object, and a finding keeps every field the
        # prose asked for (location, code, observed, inferred, data flow,
        # attacker, impact, PoC, remediation) without the scaffolding.
        #
        # The JSON is rendered straight back into the canonical section
        # markdown before anything else sees it, so splitting, merging,
        # counting, caching, the relevance filter and consolidation read the
        # same shape as before. A batch whose answer is not usable JSON is
        # asked again in the prose format.
        _SEV_TOKEN = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW",
                      "info": "INFO", "informational": "INFO"}
        _SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
                      "info": "INFO", "informational": "INFO"}

        def _heavy_json_parse(text, wanted):
            """Sections from a JSON answer: (list of section dicts, cross_cutting dict).

            Tolerant: strips fences, accepts raw newlines inside strings, and
            when the whole object does not parse (an answer cut off at the
            output limit), keeps every complete section object it can find.
            Returns ([], {}) when nothing usable is there."""
            t = (text or "").strip()
            t = re.sub(r"^```(?:json)?\s*|\s*```\s*$", "", t)
            dec = json.JSONDecoder(strict=False)
            start = t.find("{")
            obj = None
            if start >= 0:
                try:
                    obj, _ = dec.raw_decode(t[start:])
                except Exception:
                    obj = None
            secs, cross = [], {}
            if isinstance(obj, dict) and isinstance(obj.get("sections"), list):
                secs = [s for s in obj["sections"] if isinstance(s, dict)]
                cross = obj.get("cross_cutting") if isinstance(obj.get("cross_cutting"), dict) else {}
            else:
                for m in re.finditer(r'\{\s*"id"\s*:', t):
                    try:
                        s, _ = dec.raw_decode(t[m.start():])
                    except Exception:
                        continue
                    if isinstance(s, dict) and s.get("id"):
                        secs.append(s)
            out, seen = [], set()
            for s in secs:
                sid = str(s.get("id") or "").strip().lstrip("V").replace("ASVS-", "")
                if sid in wanted and sid not in seen:
                    seen.add(sid)
                    out.append(dict(s, id=sid))
            return out, cross

        def _fill_files(sections, batch_paths, all_paths):
            """Give each JSON finding a full, in-scope path where it is clear.

            A finding with no file, from a batch of one file, is about that
            file. A bare or shortened name ("disagg_proxy_demo.py") that ends
            exactly one path of the batch -- or failing that, of the bundle --
            becomes that path. Anything else is left as the model wrote it.
            Reports showed findings with no file or a bare file name, which
            the patch step and triage then cannot place."""
            def _resolve(name):
                n = str(name or "").strip().strip("`").lstrip("./").lstrip("/")
                if not n:
                    return None
                for pool in (batch_paths, all_paths):
                    if n in pool:
                        return n
                    hits = [q for q in pool if q.endswith("/" + n)]
                    if len(hits) == 1:
                        return hits[0]
                    if hits:
                        return None
                return None
            for s in sections or []:
                for key in ("findings", "positive"):
                    for f in (s.get(key) or []):
                        if not isinstance(f, dict):
                            continue
                        cur = f.get("file")
                        if isinstance(cur, list):
                            cur = cur[0] if cur else ""
                        cur = str(cur or "").strip()
                        if cur.lower() in ("", "null", "none", "n/a", "unknown"):
                            if key == "findings" and len(batch_paths) == 1:
                                f["file"] = batch_paths[0]
                            continue
                        _path, _sep, _rest = cur.partition(":")
                        full = _resolve(_path)
                        if full and full != _path:
                            f["file"] = full + (_sep + _rest if _sep else "")

        def _heavy_json_render(sections, cross, names):
            """The canonical section markdown for parsed JSON sections."""
            def _txt(v):
                if v is None:
                    return ""
                if isinstance(v, (list, tuple)):
                    return "; ".join(_txt(x) for x in v if x not in (None, ""))
                return str(v).strip()

            parts = []
            for s in sections:
                sid = s["id"]
                verdict = str(s.get("verdict") or "").strip().lower()
                reason = _txt(s.get("reason"))
                vline = {"pass": "Pass", "fail": "Fail", "partial": "Partial",
                         "na": "N/A", "n/a": "N/A", "inconclusive": "INCONCLUSIVE"}.get(verdict, verdict.title() or "Unknown")
                if vline == "N/A":
                    vtext = f"**Verdict:** N/A -- not applicable: {reason}" if reason else "**Verdict:** N/A -- not applicable"
                elif vline == "INCONCLUSIVE":
                    vtext = f"**Verdict:** INCONCLUSIVE -- {reason}"
                else:
                    vtext = f"**Verdict:** {vline}" + (f" -- {reason}" if reason else "")
                # The marker tells the relevance filter this section is in the
                # canonical rendering, so its findings can be read back in code
                # and triage can answer with decisions only.
                block = [f"## ASVS-{sid}: {names.get(sid, 'ASVS requirement ' + sid)}", "",
                         "<!-- asvs-json v1 -->", "",
                         vtext, "", f"### Findings for {sid}", ""]
                fnd = [f for f in (s.get("findings") or []) if isinstance(f, dict) and _txt(f.get("title"))]
                order = ["critical", "high", "medium", "low", "info", "informational"]
                fnd.sort(key=lambda f: order.index(str(f.get("severity") or "low").lower())
                         if str(f.get("severity") or "low").lower() in order else 3)
                counters = {}
                for f in fnd:
                    sev = str(f.get("severity") or "low").strip().lower()
                    tok = _SEV_TOKEN.get(sev, "LOW")
                    counters[tok] = counters.get(tok, 0) + 1
                    loc = _txt(f.get("file"))
                    if f.get("line") not in (None, "", 0):
                        loc += f":{f.get('line')}"
                    if _txt(f.get("function")):
                        loc += f" (`{_txt(f.get('function'))}`)"
                    block += [f"#### [{_SEV_LABEL.get(sev, 'LOW')}] {_txt(f.get('title'))}", "",
                              f"**Finding ID:** ASVS-{sid.replace('.', '')}-{tok}-{counters[tok]:03d}  ",
                              f"**Severity:** {_SEV_LABEL.get(sev, 'LOW').title()}  "]
                    if _txt(f.get("cwe")) and _txt(f.get("cwe")).lower() not in ("null", "none", "n/a"):
                        block.append(f"**CWE:** {_txt(f.get('cwe'))}  ")
                    if loc:
                        block.append(f"**Location:** {loc}")
                    block.append("")
                    code = str(f.get("code") or "").strip("\n")
                    if code.strip():
                        code = code.replace("```", "'''")
                        block += ["```", code, "```", ""]
                    for label, key in (("Observed", "observed"), ("Inferred", "inferred"),
                                       ("Data flow", "data_flow"), ("Attacker capability", "attacker"),
                                       ("Impact", "impact"), ("Proof of concept", "poc"),
                                       ("Source check", "source_check"),
                                       ("Remediation", "remediation")):
                        val = _txt(f.get(key))
                        if val:
                            block += [f"**{label}:** {val}", ""]
                if not fnd:
                    block += ["No findings detected.", ""]
                block += [f"### Security Controls Inventory for {sid}", ""]
                ctrls = [_txt(c) for c in (s.get("controls") or []) if _txt(c)]
                block += ([f"- {c}" for c in ctrls] or ["No applicable controls in this scope."]) + [""]
                block += [f"### Positive Patterns for {sid}", ""]
                pos = []
                for p in (s.get("positive") or []):
                    if isinstance(p, dict) and _txt(p.get("name") or p.get("what")):
                        ref = _txt(p.get("file"))
                        if ref and p.get("line") not in (None, "", 0):
                            ref += f":{p.get('line')}"
                        pos.append(f"- **{_txt(p.get('name')) or 'Control'}**: {_txt(p.get('what'))}"
                                   + (f" -- {ref}" if ref else ""))
                    elif _txt(p):
                        pos.append(f"- {_txt(p)}")
                block += (pos or ["None identified."]) + [""]
                parts.append("\n".join(block).rstrip() + "\n")
            obs = [_txt(x) for x in ((cross or {}).get("observations") or []) if _txt(x)]
            rec = [_txt(x) for x in ((cross or {}).get("recommendations") or []) if _txt(x)]
            parts.append("## Cross-cutting Architecture Observations\n\n"
                         + ("\n".join(f"- {x}" for x in obs) or "None.") + "\n")
            parts.append("## Cross-cutting Recommendations\n\n"
                         + ("\n".join(f"- {x}" for x in rec) or "None.") + "\n")
            return "\n".join(parts)

        async def _single_pass_consolidate(results, asvs_description, tier_name):
            """T8: One Sonnet call merges ≤4 batch results — no multi-round loop."""
            prompt = f"""You are consolidating multiple security audit batch results into a single unified analysis.

ASVS Requirements being audited:
{asvs_description}

NOTE: This is a bundled multi-section audit. The output MUST preserve the
per-section structure (## ASVS-{{section}}: ... headers). Do NOT merge findings
across different ASVS sections — only deduplicate WITHIN a section.

## Consolidation Rules:
1. DEDUPLICATE — Within each section, merge findings describing the same vulnerability
2. CHECK CONTRADICTIONS — If something appears as a positive pattern in ANY batch, remove from findings
3. VERIFY DATA ORIGINS — Remove findings where source is database/config without user injection path
4. CONSISTENT SEVERITY — Ensure similar issues have the same severity
5. REMOVE OUT-OF-SCOPE — Exclude test files, dev scripts
6. PRESERVE SPECIFICS — Keep all exact code references, line numbers, and technical details

Consolidate these analysis results into a single report with the per-section structure intact.

BATCH RESULTS TO CONSOLIDATE:
        """ + "\n---\n".join(results)

            messages = [{"role": "user", "content": prompt}]
            # Sonnet 4.6 allows up to 64K output (vs 4.5's 32K).
            # Consolidation is output-heavy; raise to 48000, under the ceiling.
            #
            # THINKING OFF BY DEFAULT. This call is mechanical: deduplicate
            # within a section, drop contradicted findings, preserve
            # references. Reasoning buys little and is charged against the
            # same output budget as the answer, so it comes straight out of
            # the sections at the end of the list.
            #
            # Measured on the 2026-11-10 runs: 24 of 116 consolidations hit
            # finish_reason=length, every one at max_tokens=16000. The worst
            # spent 18,266 chars on reasoning out of 64,491 total (28%); an
            # earlier one spent 22,001 of 64,622 (34%). Each truncation drops
            # the trailing sections' headings, and the splitter then cannot
            # find them: all 7 parse failures across both runs were in the
            # last three positions of their bundle, six of them dead last.
            #
            # ASVS_AUDIT_CONSOLIDATION_REASONING=<effort> turns it back on if
            # merge quality suffers. Read directly rather than through
            # _load_tiers so it stays optional.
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
                # call_llm has exhausted its centralized retries. Fall
                # back to raw-joining the batch results rather than
                # losing them entirely — the consolidated structure is
                # degraded but the findings are preserved for downstream
                # processing.
                print(f"    Single-pass consolidation failed, joining raw: {e}", flush=True)
                return "\n\n---\n\n".join(results)

        async def _multi_round_consolidate(results, asvs_description, tier_name, context_window):
            """Original multi-round behavior, kicks in only for >4 batch results."""
            template = f"""You are consolidating multiple security audit batch results into a single unified analysis.

ASVS Requirements:
{asvs_description}

NOTE: This is a bundled multi-section audit. Preserve per-section structure
(## ASVS-{{section}}: ... headers). Deduplicate WITHIN sections only.

## Consolidation Rules:
1. DEDUPLICATE - Merge findings describing the same vulnerability within a section
2. CHECK CONTRADICTIONS - If something appears as a positive pattern in ANY batch, remove from findings
3. VERIFY DATA ORIGINS - Remove findings where source is database/config without user injection path
4. CONSISTENT SEVERITY - Ensure similar issues have same severity
5. REMOVE OUT-OF-SCOPE - Exclude test files, dev scripts
6. VERIFY COMPLETENESS - For each vulnerability, confirm related functions were checked

BATCH RESULTS TO CONSOLIDATE:
        """
            # Sonnet 4.6 allows 64K output; raise from 16384 so each round
            # emits more and fewer rounds are needed. Under the ceiling.
            #
            # Thinking off here too, for the reason given in
            # _single_pass_consolidate: each round is the same mechanical
            # merge, and reasoning is charged against the same output budget.
            # max_cons_content below bounds a round's INPUT; nothing bounds
            # its output, so a round can truncate exactly as a single pass
            # can. On the 2026-11-10 runs 13 of 116 consolidations took this
            # path, and the two bundles that lost the most sections -- 2.1.1
            # (2 lost) and 2.3.1 (3 lost) -- were among them.
            # ASVS_AUDIT_CONSOLIDATION_REASONING applies to both paths.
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
                # Returning None signals the caller to fall back to its
                # raw-join behavior. call_llm has already done its
                # central backoff and failed; immediate further retry
                # here would be redundant.
                return None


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
        # Parse input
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

        namespaces = params.get('namespaces') or ([params.get('namespace')] if params.get('namespace') else [])

        asvs_sections = params.get('asvs_sections') or []
        if isinstance(asvs_sections, str):
            asvs_sections = [s.strip() for s in asvs_sections.split(',') if s.strip()]
        if not asvs_sections and params.get('asvs'):
            # Tolerate single-section call but warn
            asvs_sections = [params['asvs']]

        include_files = params.get('includeFiles', [])
        severity_threshold = params.get('severityThreshold', '')
        domain_context = params.get('domainContext', '')
        # Security posture (parallel to audit guidance, SEPARATE): pre-synthesized
        # project security profile from Step 1.5. Context to focus analysis and
        # frame findings, NOT authorization to skip. Injected into the prompt below.
        _sp_ns_in = (params.get('security_profile_namespaces')
                     or params.get('security_profile_namespace') or '').strip()
        security_posture_text = ""
        if _sp_ns_in:
            try:
                _sp_ns = data_store.use_namespace(_sp_ns_in)
                _pp = _sp_ns.get('profile.md')
                if _pp and isinstance(_pp, str) and len(_pp) > 100:
                    security_posture_text = _pp
                    print(f"[bundle] loaded PROJECT SECURITY POSTURE from {_sp_ns_in} "
                          f"({len(_pp)} chars)", flush=True)
            except Exception as _e:
                print(f"[bundle] could not load security posture ({_e}); continuing", flush=True)
        false_positive_guidance = params.get('falsePositiveGuidance', [])

        if not namespaces:
            all_ns = data_store.list_namespaces()
            file_ns = [ns for ns in all_ns if ns.startswith("files:")]
            if file_ns:
                namespaces = file_ns

        if not namespaces:
            return {"outputText": json.dumps({
                "error": f"No namespaces provided. Available: {data_store.list_namespaces()}"
            })}

        if not asvs_sections:
            return {"outputText": json.dumps({
                "error": "No ASVS sections specified. Provide `asvs_sections` as a list."
            })}

        repo_name = "unknown"
        for ns in namespaces:
            if ns.startswith("files:"):
                repo_name = ns.replace("files:", "")
                break

        # Single identifier line per bundle — first section serves as a
        # short label, and the full section list shows what's in flight.
        # Other startup info (namespaces, file scope, severity threshold)
        # are constant across all bundles in a run; the orchestrator
        # already prints them once. Don't repeat per-bundle.
        bundle_label = asvs_sections[0] if asvs_sections else "?"
        print(f"[bundle {bundle_label}] sections: {asvs_sections}", flush=True)

        if len(asvs_sections) == 1:
            print(f"[bundle {bundle_label}] WARNING: called with 1 section. "
                  f"For single-section audits prefer asvs_audit directly.", flush=True)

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

        AGENT_NAME = "asvs_bundle"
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

        # Named per-call-site overrides. Shares the ASVS_AUDIT_* override vars
        # with asvs_audit: bundle is audit with section bundling, and the two
        # had byte-identical tier definitions before this refactor.
        CONSOLIDATION_MAX_TOKENS = int(_extras["ASVS_AUDIT_CONSOLIDATION_MAX_TOKENS"])
        CONSOLIDATION_TIMEOUT = int(_extras["ASVS_AUDIT_CONSOLIDATION_TIMEOUT"])
        CONSOLIDATION2_MAX_TOKENS = int(_extras["ASVS_AUDIT_CONSOLIDATION2_MAX_TOKENS"])
        CONSOLIDATION2_TIMEOUT = int(_extras["ASVS_AUDIT_CONSOLIDATION2_TIMEOUT"])
        INVENTORY_TIMEOUT = int(_extras["ASVS_AUDIT_INVENTORY_TIMEOUT"])
        UTILITY_TIMEOUT = int(_extras["ASVS_AUDIT_UTILITY_TIMEOUT"])

        # Tier handles. MEDIUM was "SONNET", LIGHT was "HAIKU", HEAVY was
        # "OPUS" -- names that were dead once all three pointed at
        # the same model. Bundled output is larger, which is what HEAVY's
        # max_tokens budget is sized for.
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
        # The model inventory's settings, printed when it runs: a bundle that
        # uses the code map makes no inventory call, and these lines misled.
        _inv_log = []
        if _inv_tier_name != "MEDIUM":
            _inv_log.append(f"  Inventory tier: {_inv_tier_name} ({INV['provider']}/{INV['model']}, "
                            f"context {INVENTORY_CONTEXT:,}, concurrency {INV['concurrency']})")

        INVENTORY_PARAMS = dict(INV["params"] or {})
        # The inventory's own answer limit. A code inventory restates every
        # function and route it sees, so on qwen3-8b at the LIGHT tier's 8,192
        # tokens it kept running past the end (release-app,
        # 2026-12-11; rai-governor run A: 12 cut-offs) even after batches were
        # sized by the answer and redone in halves -- a single large file can't
        # be split. qwen3-8b is served at 40,960, so 16,384 still leaves ~22k
        # of input budget. Batch size follows this limit (see _by_answer).
        _inv_mt = (os.environ.get("ASVS_AUDIT_INVENTORY_MAX_TOKENS") or "").strip()
        if _inv_mt:
            try:
                INVENTORY_PARAMS["max_tokens"] = int(_inv_mt)
                _inv_log.append(f"  Inventory max_tokens: {int(_inv_mt):,} "
                                f"(tier default {(INV['params'] or {}).get('max_tokens', '?')})")
            except ValueError:
                print(f"  ASVS_AUDIT_INVENTORY_MAX_TOKENS={_inv_mt!r} is not a number; "
                      f"using the tier's", flush=True)
        _inv_reasoning = (os.environ.get("ASVS_AUDIT_INVENTORY_REASONING") or "").strip()
        if _inv_reasoning:
            if _inv_reasoning.lower() in ("none", "omit", "off", ""):
                INVENTORY_PARAMS.pop("reasoning_effort", None)
            else:
                INVENTORY_PARAMS["reasoning_effort"] = _inv_reasoning.lower()
            _inv_log.append(f"  Inventory reasoning: {_inv_reasoning.lower()} "
                            f"(tier default {(INV['params'] or {}).get('reasoning_effort', 'omitted')})")

        LIGHT_CONTEXT = get_context_window(LIGHT["provider"], LIGHT["model"])
        HEAVY_CONTEXT = get_context_window(HEAVY["provider"], HEAVY["model"])

        # Which tier consolidates bundle results into finding text. Mirrors
        # asvs_audit: default HEAVY so synthesis keeps the analysis model's
        # depth rather than being compressed by a weaker MEDIUM model. Bundle
        # and audit share ASVS_AUDIT_SYNTHESIS_TIER so a single setting keeps
        # both consolidation paths on the same tier -- otherwise a bundle that
        # consolidates would write findings on MEDIUM while audit writes on
        # HEAVY, giving inconsistent depth within one report.
        _synth_tier_name = (_extras["ASVS_AUDIT_SYNTHESIS_TIER"] or "HEAVY").strip().upper()
        if _synth_tier_name not in ("HEAVY", "MEDIUM", "LIGHT"):
            raise ValueError(
                f"ASVS_AUDIT_SYNTHESIS_TIER must be HEAVY, MEDIUM or LIGHT "
                f"(got {_synth_tier_name!r})"
            )
        SYNTHESIS_TIER = _synth_tier_name
        SYNTHESIS = {"HEAVY": HEAVY, "MEDIUM": MEDIUM, "LIGHT": LIGHT}[SYNTHESIS_TIER]
        SYNTHESIS_CONTEXT = get_context_window(SYNTHESIS["provider"], SYNTHESIS["model"])
        # Ask for every tier's budget up front, so token estimates are on the
        # same footing (no 1.05 factor on budgeted providers) from the start.
        for _t in (LIGHT, MEDIUM, HEAVY, INV, SYNTHESIS):
            input_budget(_t)
        if _BUDGETED_PROVIDERS:
            print(f"  Platform input budgets in use for: {', '.join(sorted(_BUDGETED_PROVIDERS))}",
                  flush=True)

        medium_semaphore = asyncio.Semaphore(MEDIUM["concurrency"])
        heavy_semaphore = asyncio.Semaphore(HEAVY["concurrency"])
        light_semaphore = asyncio.Semaphore(LIGHT["concurrency"])

        # Cache key uses ALL bundled sections so re-runs with same bundle hit cache
        bundle_key = "+".join(sorted(asvs_sections))
        cache_key_prefix = f"bundle-{bundle_key}-{'-'.join(namespaces)}"
        relevance_cache_ns = data_store.use_namespace(f"audit-cache:relevance:{cache_key_prefix}")
        analysis_cache_ns = data_store.use_namespace(f"audit-cache:analysis:{cache_key_prefix}")

        # =============================================================
        # Step 0: Load ASVS context for ALL bundled sections
        # =============================================================
        asvs_descriptions = {}  # section_id -> description string
        try:
            asvs_ns = data_store.use_namespace("asvs")
            for section_id in asvs_sections:
                req = asvs_ns.get(f"asvs:requirements:{section_id}")
                if req:
                    parts = [f"ASVS Requirement {section_id}"]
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
                    asvs_descriptions[section_id] = "\n".join(parts)
                else:
                    asvs_descriptions[section_id] = f"ASVS Requirement {section_id}"
        except Exception as e:
            print(f"[bundle {bundle_label}] WARNING: Could not load ASVS requirements: {e}", flush=True)
            for section_id in asvs_sections:
                asvs_descriptions[section_id] = f"ASVS Requirement {section_id}"

        combined_asvs_description = "\n\n".join(
            f"### Requirement {sid}\n{desc}" for sid, desc in asvs_descriptions.items()
        )

        # =============================================================
        # Step 1: Read & filter files
        # =============================================================

        # The orchestrator's contract: namespaces[0] is the primary
        # source-code namespace and is subject to include_files
        # filtering. Subsequent namespaces (from supplementalData) are
        # supplemental — guidance docs, threat models, vendored libs,
        # config overlays, related-repo code — and should NOT be filtered
        # by patterns that were generated for the source code. They load
        # fully so the model sees them in every Opus call regardless of
        # how discovery scoped the source files.
        #
        # Within supplemental namespaces we distinguish TWO kinds by
        # namespace prefix:
        #   - "audit_guidance:*" → AUTHORITATIVE GUIDANCE
        #     Documents that calibrate which findings are real vs. by-
        #     design (project AGENTS.md, security_model.rst, etc.).
        #     Rendered later in a dedicated "Project Security Guidance
        #     (Authoritative)" prompt section, NOT as source files.
        #   - any other supplemental namespace → SUPPLEMENTAL CODE
        #     Vendored libraries, config files, related-repo overlays.
        #     Rendered as source code in the prompt and audited normally.
        #
        # Both kinds bypass the include_files / SKIP / relevance filters
        # (operator opted them in explicitly). The distinction is purely
        # how they appear in the final Opus prompt.
        all_files = {}
        supplemental_keys = set()  # all non-primary keys (filter-exempt)
        guidance_keys = set()       # subset of supplemental from audit_guidance:* namespaces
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
                    # emitting empty per-section stubs — the audit will
                    # cost more tokens but actually produce findings.
                    print(f"  [bundle] namespace '{ns}' (primary): "
                          f"include_files matched 0 of {pre_filter_count} "
                          f"keys — FALLING BACK to unfiltered. Bad "
                          f"discovery patterns (first 5):", flush=True)
                    for p in include_files[:5]:
                        print(f"    - {p!r}", flush=True)
                    # `keys` left as-is (unfiltered)
                else:
                    keys = filtered_keys
                    print(f"  [bundle] namespace '{ns}' (primary): "
                          f"{len(keys)} keys after include_files filter", flush=True)
            else:
                if is_primary:
                    scope = "primary"
                elif is_guidance:
                    scope = "supplemental-guidance"
                else:
                    scope = "supplemental-code"
                print(f"  [bundle] namespace '{ns}' ({scope}): "
                      f"{len(keys)} keys (no filter)", flush=True)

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

        # Guard checks the primary count specifically. An audit that
        # has zero source files but loaded supplemental docs is still
        # a degenerate case — the audit's job is to look at code, not
        # documentation. Error out the same way as before.
        # Error message text preserved verbatim so existing log/
        # inspection tooling that pattern-matches on it (notably
        # inspect_audit_findings.py looking for the "No files found
        # in namespaces" substring) keeps working.
        if primary_file_count == 0:
            return {"outputText": json.dumps({
                "error": f"No files found in namespaces {namespaces}"
            })}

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
            # Supplemental files (from supplementalData namespaces) bypass
            # the skip rules entirely. The user explicitly opted in to
            # including them, and the SKIP_FILES list contains things
            # like README.md and CONTRIBUTING.md that are legitimate
            # guidance-doc names — they'd be dropped otherwise.
            if key in supplemental_keys:
                filtered_files[key] = content
                continue
            if should_skip_file(key):
                skipped_count += 1
                continue
            filtered_files[key] = content

        if not filtered_files:
            return {"outputText": json.dumps({
                "error": f"All {len(all_files)} files filtered out by skip rules"
            })}

        # T5: file-set-hash inventory cache key
        # v2: the inventory now follows discover's file order (see
        # sorted_relevant), and a cut drops its tail, so an inventory built
        # in the old alphabetical order must not be reused.
        # One namespace, keyed by the file-set hash: a namespace per hash
        # added one to the store for every new file set, thousands of them.
        inventory_cache_ns = data_store.use_namespace("audit-cache:inventory:v2")
        # The key was the file NAMES alone: a later commit with changed code,
        # a different inventory model or a new inventory prompt all got the
        # old inventory back, and this namespace is never cleared. It now
        # also covers the files' contents, the model that writes it and the
        # prompt version (bump _INV_PROMPT_VERSION when the prompt changes).
        _INV_PROMPT_VERSION = "p4"
        _content_hash = hashlib.sha256("\n".join(
            f"{k}\0{hashlib.sha256(str(filtered_files[k]).encode()).hexdigest()}"
            for k in sorted(filtered_files)).encode()).hexdigest()[:16]
        inventory_cache_key = (f"result:{_content_hash}:{INV['provider']}/{INV['model']}:"
                               f"{_INV_PROMPT_VERSION}")

        # =============================================================
        # Step 2: Relevance filtering (Haiku) [T9]
        # =============================================================
        if include_files:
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
            cached_relevance = relevance_cache_ns.get("scores")
            if cached_relevance:
                relevance_scores = cached_relevance
            else:
                file_previews = {}
                # Relevance prompts are previews in, a short score list out:
                # with a platform budget they may fill most of it.
                _light_budget = input_budget(LIGHT)
                SAFE_HAIKU_LIMIT = (int(_light_budget * float(os.environ.get(
                                        "ASVS_LIGHT_BUDGET_FRACTION", "0.75")))
                                    if _light_budget else int(LIGHT_CONTEXT * 0.40))

                relevance_prompt_template = f"""You are a security auditor performing file relevance filtering.

ASVS Requirements being audited (a file may be relevant to ANY of them):
{combined_asvs_description}

Below are file paths with previews (first ~200 lines) from a codebase.
Rate each file's relevance to ANY of the ASVS requirements above on a scale of 0-10:
- 10: Directly implements or should implement controls for these requirements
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

                # Per-file preview cap. A 200-line slice is NOT a safe bound:
                # on huge repos a single file can have 200 lines whose token
                # count exceeds the whole batch budget, and the batcher below
                # cannot split a single entry — so it ships one oversized
                # prompt and Bedrock 400s with "prompt is too long" (observed
                # at 201,122 tokens > 200000). Cap each preview to a fraction
                # of the batch budget so no lone file can blow the window.
                PER_FILE_PREVIEW_TOKEN_CAP = max(1000, preview_budget // 4)

                file_previews = {}
                for path, content in filtered_files.items():
                    # Supplemental files are out-of-scope for relevance
                    # scoring — they're project guidance, not auditable
                    # code. Don't waste Haiku tokens rating them and
                    # don't let a low score drop them downstream; they
                    # get force-included below regardless.
                    if path in supplemental_keys:
                        continue
                    lines = content.split('\n')
                    preview = '\n'.join(lines[:200])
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

                relevance_scores = {}

                async def filter_batch(i, batch):
                    # Startup stagger BEFORE acquiring the semaphore so a
                    # sleeping coroutine doesn't hold one of the few Haiku
                    # slots. gather() launches every batch at once; without
                    # this the first LIGHT["concurrency"] calls hit Bedrock in
                    # the same instant and throttle immediately. Spread the
                    # opening burst across a few seconds.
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
                        # call_llm handles retries with exponential backoff.
                        # If we get here with an exception, retries have been
                        # exhausted (or it's a non-retryable error like a bad
                        # JSON response). Fall back to score=5 for every
                        # file in the batch — the audit will include them
                        # all rather than losing them silently.
                        try:
                            content_resp, _ = await call_llm(
                                provider=LIGHT["provider"], model=LIGHT["model"],
                                messages=messages, parameters=LIGHT["params"],
                                timeout=UTILITY_TIMEOUT,
                                cache_prefix=relevance_prompt_template, **_stream_kw(LIGHT))
                            json_match = re.search(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', content_resp, re.DOTALL)
                            if json_match:
                                scores = json.loads(json_match.group())
                                return scores
                        except Exception as e:
                            print(f"[bundle {bundle_label}] relevance batch {i+1} FAILED: {e}", flush=True)
                        print(f"[bundle {bundle_label}] WARNING: relevance batch {i+1} defaulting {len(batch)} files to score=5", flush=True)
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
                # Supplemental files always pass the relevance gate.
                # They weren't scored by Haiku (see exclusion above)
                # and represent intentionally included context.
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

        if not relevant_files:
            return {"outputText": json.dumps({
                "mode": "bundled",
                "asvs_sections": asvs_sections,
                "per_section": {sid: {
                    "report": _empty_section_report(sid, asvs_descriptions.get(sid, ""),
                                                    repo_name, audit_date,
                                                    0, len(filtered_files), skipped_count),
                    "findings": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
                    "files_analyzed": 0,
                    "files_total": len(filtered_files),
                    "files_skipped": skipped_count,
                } for sid in asvs_sections},
                "raw_consolidated": "",
            }, default=str)}

        # =============================================================
        # CODE MAP, BUILT IN CODE. What every file declares -- functions with
        # their parameters and return types, classes, routes and the
        # dependencies declared on them -- and who calls what across files.
        # No model call: Python is read with ast, other languages with
        # patterns, so it costs seconds where the model inventory cost
        # hundreds of calls, comes out the same on every run, and can be
        # asked for any file or function at any level of detail:
        #
        #   one line per file          (the selection digest, as before)
        #   names and routes           _cm_card(path, "names")
        #   signatures and callers     _cm_card(path, "full")
        #   the source of some parts   _cm_slice(path, kept part numbers)
        #
        # On a 17k-file gateway (2026-12-15) the model inventory of one domain
        # was 418 calls for 1,215 files and 260k tokens, of which 24k fit the
        # prompt: 1,128 files' entries were thrown away, every bundle.
        # =============================================================
        _CM_ROUTE = {"get", "post", "put", "delete", "patch", "head", "options",
                     "api_route", "route", "websocket"}
        _CM_COMMON = {"get", "set", "run", "main", "init", "close", "open", "start", "stop",
                      "update", "create", "delete", "remove", "add", "list", "find", "check",
                      "validate", "process", "handle", "execute", "load", "save", "read", "write",
                      "send", "call", "build", "parse", "format", "render", "setup", "reset",
                      "append", "extend", "items", "keys", "values", "copy", "join", "split",
                      "strip", "lower", "upper", "encode", "decode", "dumps", "loads", "print",
                      "isinstance", "len", "str", "int", "dict", "getattr", "setattr", "hasattr",
                      "super", "range", "sorted", "enumerate", "zip", "any", "all", "max", "min",
                      "debug", "info", "warning", "error", "exception", "format_exc", "sleep",
                      "gather", "create_task", "model_dump", "json", "to_dict", "from_dict",
                      "derive", "default", "unwrap", "expect", "clone", "to_string", "to_owned",
                      "is_empty", "is_some", "is_none", "map_err", "unwrap_or", "collect",
                      "usestate", "useeffect", "usememo", "usecallback", "useref", "require",
                      "foreach", "filter", "reduce", "tostring", "stringify", "println", "printf"}

        def _cm_clip(s, n):
            s = " ".join(str(s).split())
            return s if len(s) <= n else s[:max(0, n - 3)] + "..."

        def _cm_python(path, text):
            """One Python file via ast, or None when it does not parse."""
            import ast as _ast
            try:
                tree = _ast.parse(text)
            except Exception:
                return None
            _unparse = getattr(_ast, "unparse", None)

            def src(node, n):
                if node is None:
                    return ""
                try:
                    return _cm_clip(_unparse(node) if _unparse else _ast.dump(node), n)
                except Exception:
                    return ""

            def chain(node):
                parts = []
                while isinstance(node, _ast.Attribute):
                    parts.append(node.attr)
                    node = node.value
                if isinstance(node, _ast.Name):
                    parts.append(node.id)
                    return tuple(reversed(parts))
                return (("?",) + tuple(reversed(parts))) if parts else None

            def deps_in(node):
                """Names passed to Depends(...) / Security(...) anywhere under node."""
                out = []
                for c in _ast.walk(node):
                    if isinstance(c, _ast.Call):
                        ch = chain(c.func)
                        if ch and ch[-1] in ("Depends", "Security") and c.args:
                            out.append(src(c.args[0], 60))
                return out

            def signature(fn):
                a = fn.args
                out = []
                pos = list(getattr(a, "posonlyargs", [])) + list(a.args)
                dflt = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)

                def one(arg, d):
                    s = arg.arg
                    if arg.annotation is not None:
                        s += ": " + src(arg.annotation, 50)
                    if d is not None:
                        # Where a parameter comes from is in its default, and
                        # "= ..." is itself FastAPI for "required". Written for
                        # Cookie(...), it made a session cookie read as a
                        # query parameter (rai-governor, 2026-12-21).
                        t = src(d, 110)
                        ch = chain(d.func) if isinstance(d, _ast.Call) else None
                        if len(t) <= 12 or (ch and ch[-1] in (
                                "Depends", "Security", "Cookie", "Header", "Query", "Path",
                                "Body", "Form", "File")):
                            s += " = " + t
                        else:
                            s += f" = {ch[-1]}(<cut>)" if ch else " = <default cut>"
                    return s
                for arg, d in zip(pos, dflt):
                    if arg.arg in ("self", "cls"):
                        continue
                    out.append(one(arg, d))
                if a.vararg:
                    out.append("*" + a.vararg.arg)
                elif a.kwonlyargs:
                    out.append("*")
                for arg, d in zip(a.kwonlyargs, a.kw_defaults):
                    out.append(one(arg, d))
                if a.kwarg:
                    out.append("**" + a.kwarg.arg)
                s = f"{fn.name}({', '.join(out)})"
                if fn.returns is not None:
                    s += " -> " + src(fn.returns, 60)
                if isinstance(fn, _ast.AsyncFunctionDef):
                    s = "async " + s
                return _cm_clip(s, 320)

            def first_line(node):
                return node.lineno if not getattr(node, "decorator_list", None) else min(
                    [node.lineno] + [d.lineno for d in node.decorator_list])

            def doc(node):
                try:
                    d = _ast.get_docstring(node)
                except Exception:
                    d = None
                if not d:
                    return ""
                return _cm_clip(d.strip().split("\n\n")[0], 140)

            pkg = path[:-3].split("/") if path.endswith(".py") else path.split("/")
            rec = {"lang": "py", "lines": text.count("\n") + 1, "symbols": [], "routes": [],
                   "imports": {}, "stars": [], "wiring": [], "router_deps": {}}

            for node in _ast.walk(tree):
                if isinstance(node, _ast.Import):
                    for al in node.names:
                        if al.asname:
                            rec["imports"][al.asname] = (al.name, None)
                        else:
                            rec["imports"][al.name.split(".")[0]] = (al.name.split(".")[0], None)
                elif isinstance(node, _ast.ImportFrom):
                    base = ".".join(pkg[:-node.level]) if node.level else ""
                    mod = ".".join(x for x in (base, node.module or "") if x)
                    for al in node.names:
                        if al.name != "*":
                            rec["imports"][al.asname or al.name] = (mod, al.name)
                        else:
                            rec["stars"].append(mod)

            # Module-level names bound to dependencies, e.g.
            #   _AUTH_DEPENDENCIES = [Depends(user_api_key_auth)]
            # so `dependencies=_AUTH_DEPENDENCIES` on a route resolves. On
            # one large repo such routes were listed as having no
            # dependency, and the audit reported them as unauthenticated.
            const_deps = {}
            for node in tree.body:
                tgts, val = [], None
                if isinstance(node, _ast.Assign):
                    tgts, val = [t for t in node.targets if isinstance(t, _ast.Name)], node.value
                elif isinstance(node, _ast.AnnAssign) and isinstance(node.target, _ast.Name):
                    tgts, val = [node.target], node.value
                if tgts and val is not None and not isinstance(val, _ast.Call):
                    found = deps_in(val)
                    if not found and isinstance(val, (_ast.List, _ast.Tuple)):
                        # a list built from other such names
                        for el in val.elts:
                            nm = el.value if isinstance(el, _ast.Starred) else el
                            if isinstance(nm, _ast.Name):
                                found += const_deps.get(nm.id, [])
                    if found:
                        for t in tgts:
                            const_deps[t.id] = found
                elif tgts and isinstance(val, _ast.Call):
                    ch0 = chain(val.func)
                    if ch0 and ch0[-1] in ("Depends", "Security") and val.args:
                        for t in tgts:
                            const_deps[t.id] = [src(val.args[0], 60)]

            def deps_of(node):
                """Dependencies in an expression: Depends(...) written inline,
                or a module-level name (or list of names) bound to some."""
                out = deps_in(node)
                for c in _ast.walk(node):
                    if isinstance(c, _ast.Name):
                        for x in const_deps.get(c.id, []):
                            if x not in out:
                                out.append(x)
                return out

            def add_fn(fn, parent):
                calls = []
                for c in _ast.walk(fn):
                    if isinstance(c, _ast.Call):
                        ch = chain(c.func)
                        if ch and ch not in calls:
                            calls.append(ch)
                sym = {"name": fn.name, "qual": (parent + "." if parent else "") + fn.name,
                       "kind": "method" if parent else "def", "sig": signature(fn), "doc": doc(fn),
                       "start": first_line(fn), "end": getattr(fn, "end_lineno", fn.lineno),
                       "calls": calls[:80], "parent": parent, "route": ""}
                for d in fn.decorator_list:
                    if isinstance(d, _ast.Call):
                        ch = chain(d.func)
                        if ch and ch[-1] in _CM_ROUTE and len(ch) >= 2:
                            rp = ""
                            if d.args and isinstance(d.args[0], _ast.Constant) and isinstance(d.args[0].value, str):
                                rp = d.args[0].value
                            meth = ch[-1].upper()
                            dps = []
                            for kw in d.keywords:
                                if kw.arg == "path" and isinstance(kw.value, _ast.Constant):
                                    rp = str(kw.value.value)
                                elif kw.arg == "methods":
                                    meth = src(kw.value, 40).strip("[]").replace("'", "").replace('"', "")
                                elif kw.arg == "dependencies":
                                    dps += deps_of(kw.value)
                            dps += [x for x in deps_of(fn.args) if x not in dps]
                            rec["routes"].append({"method": meth, "path": rp, "handler": sym["qual"],
                                                  "deps": dps, "router": ch[0], "line": sym["start"]})
                            sym["route"] = (sym["route"] + "; " if sym["route"] else "") + f"{meth} {rp}"
                rec["symbols"].append(sym)

            for node in tree.body:
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    add_fn(node, "")
                elif isinstance(node, _ast.ClassDef):
                    bases = ", ".join(src(b, 40) for b in node.bases)
                    rec["symbols"].append({
                        "name": node.name, "qual": node.name, "kind": "class",
                        "sig": f"class {node.name}" + (f"({bases})" if bases else ""), "doc": doc(node),
                        "start": first_line(node), "end": getattr(node, "end_lineno", node.lineno),
                        "calls": [], "parent": "", "route": ""})
                    for sub in node.body:
                        if isinstance(sub, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                            add_fn(sub, node.name)
                elif isinstance(node, (_ast.Assign, _ast.AnnAssign, _ast.Expr)):
                    val = node.value
                    if isinstance(val, _ast.Call):
                        ch = chain(val.func)
                        if ch and ch[-1] == "APIRouter" and isinstance(node, _ast.Assign):
                            dps = []
                            for kw in val.keywords:
                                if kw.arg == "dependencies":
                                    dps = deps_of(kw.value)
                            for t in node.targets:
                                if isinstance(t, _ast.Name):
                                    rec["router_deps"][t.id] = dps
                        elif ch and ch[-1] in ("include_router", "add_api_route", "add_middleware",
                                               "add_route", "mount"):
                            rec["wiring"].append(src(val, 200))
            for r in rec["routes"]:
                for x in rec["router_deps"].get(r["router"], []):
                    if x not in r["deps"]:
                        r["deps"].append(x)
            return rec

        _CM_GENERIC = {
            "js": [
                ("def", re.compile(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(?P<name>\w+)\s*"
                                   r"(?:<[^>(]*>)?\s*\((?P<params>[^)]*)\)\s*(?::\s*(?P<ret>[^{\n]+))?", re.M)),
                ("def", re.compile(r"^(?:export\s+)?(?:const|let|var)\s+(?P<name>\w+)\s*(?::[^=\n]+)?=\s*"
                                   r"(?:async\s*)?(?:\((?P<params>[^)]*)\)|\w+)\s*(?::\s*[^=\n]+?)?\s*=>", re.M)),
                ("class", re.compile(r"^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(?P<name>\w+)"
                                     r"(?P<ret>[^{\n]*)", re.M)),
            ],
            "rs": [
                ("def", re.compile(r"^(?P<ind>[ \t]*)(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
                                   r"fn\s+(?P<name>\w+)\s*(?:<[^>{;]*>)?\s*\((?P<params>[^)]*)\)\s*"
                                   r"(?:->\s*(?P<ret>[^{;\n]+))?", re.M)),
                ("class", re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+(?P<name>\w+)", re.M)),
                ("class", re.compile(r"^impl(?:<[^>{]*>)?\s+(?P<name>[^{\n]+)", re.M)),
            ],
            "go": [
                ("def", re.compile(r"^func\s+(?:\((?P<recv>[^)]*)\)\s*)?(?P<name>\w+)\s*\((?P<params>[^)]*)\)"
                                   r"\s*(?P<ret>[^{\n]*)", re.M)),
                ("class", re.compile(r"^type\s+(?P<name>\w+)\s+(?:struct|interface)", re.M)),
            ],
            "java": [
                ("class", re.compile(r"^[ \t]*(?:(?:public|protected|private|abstract|final|static|sealed|open|"
                                     r"data|internal)\s+)*(?:class|interface|enum|record|object)\s+(?P<name>\w+)"
                                     r"(?P<ret>[^{\n]*)", re.M)),
                ("def", re.compile(r"^(?P<ind>[ \t]+)(?:(?:public|protected|private|static|final|abstract|"
                                   r"synchronized|override|suspend|internal|open)\s+)+(?:<[^>]+>\s+)?"
                                   r"(?:fun\s+)?(?:[\w<>\[\],.?]+\s+)?(?P<name>\w+)\s*\((?P<params>[^)]*)\)"
                                   r"(?P<ret>[^{;\n]*)\{", re.M)),
            ],
            "rb": [
                ("def", re.compile(r"^(?P<ind>[ \t]*)(?:def|function|public function|private function|"
                                   r"protected function)\s+(?P<name>[\w.]+)\s*\(?(?P<params>[^)\n]*)\)?", re.M)),
                ("class", re.compile(r"^(?:class|module)\s+(?P<name>[\w:]+)", re.M)),
            ],
        }
        _CM_FAMILY = {"js": "js", "jsx": "js", "ts": "js", "tsx": "js", "mjs": "js", "cjs": "js",
                      "rs": "rs", "go": "go", "java": "java", "kt": "java", "scala": "java",
                      "groovy": "java", "cs": "java", "rb": "rb", "php": "rb"}
        _CM_GEN_ROUTE = re.compile(
            r"""(?:\b(?:router|app|api|server|r)\.(get|post|put|delete|patch|all)\(\s*['"`]([^'"`\n]+)['"`]"""
            r"""|@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?['"]([^'"\n]+)['"]"""
            r"""|\.route\(\s*"([^"\n]+)"\s*,\s*(get|post|put|delete|patch)\()""")

        def _cm_generic(path, text, family):
            rec = {"lang": family, "lines": text.count("\n") + 1, "symbols": [], "routes": [],
                   "imports": {}, "wiring": [], "router_deps": {}}
            nl = [m.start() for m in re.finditer(r"\n", text)]

            def line_of(pos):
                lo, hi = 0, len(nl)
                while lo < hi:
                    mid = (lo + hi) // 2
                    if nl[mid] < pos:
                        lo = mid + 1
                    else:
                        hi = mid
                return lo + 1
            found = []
            for kind, rx in _CM_GENERIC.get(family, []):
                for m in rx.finditer(text):
                    gd = m.groupdict()
                    name = (gd.get("name") or "").strip()
                    if not name or name in ("if", "for", "while", "switch", "catch", "return", "new"):
                        continue
                    ind = len((gd.get("ind") or "").expandtabs(4))
                    if kind == "def":
                        sig = f"{name}({_cm_clip(gd.get('params') or '', 200)})"
                        ret = _cm_clip(gd.get("ret") or "", 60).strip(" {")
                        if ret:
                            sig += (" " if family == "go" else " -> ") + ret
                    else:
                        sig = _cm_clip(m.group(0), 120).rstrip(" {")
                    found.append({"name": name, "qual": name, "kind": kind if not ind else "method",
                                  "sig": _cm_clip(sig, 320), "doc": "", "start": line_of(m.start() + len(gd.get("ind") or "")),
                                  "end": 0, "calls": [], "parent": "", "route": "", "_ind": ind})
            found.sort(key=lambda s: s["start"])
            top = [s for s in found if not s["_ind"]]
            for i, s in enumerate(found):
                nxt = [t["start"] for t in found[i + 1:] if t["_ind"] <= s["_ind"]]
                s["end"] = (nxt[0] - 1) if nxt else rec["lines"]
                if s["_ind"]:
                    owner = [t for t in top if t["start"] <= s["start"] <= max(t["end"], t["start"])]
                    # ends are not known yet for later tops; the nearest top above is the owner
                    above = [t for t in top if t["start"] < s["start"]]
                    if above and above[-1]["kind"] == "class":
                        s["parent"] = above[-1]["name"]
                        s["qual"] = s["parent"] + "." + s["name"]
                s.pop("_ind", None)
            # Calls, by name: what each declaration's body invokes. Resolved later
            # only when the name is declared in exactly one other file.
            tl = text.split("\n")
            for s in found:
                if s["kind"] == "class":
                    continue
                body = "\n".join(tl[s["start"] - 1:min(s["end"], s["start"] + 400)])
                seen = []
                for n in re.findall(r"\b([A-Za-z_]\w{5,})\s*\(", body):
                    if n != s["name"] and n not in seen:
                        seen.append(n)
                s["calls"] = [(n,) for n in seen[:80]]
            rec["symbols"] = found
            for m in _CM_GEN_ROUTE.finditer(text):
                g = m.groups()
                meth, rp = (g[0], g[1]) if g[0] else ((g[2], g[3]) if g[2] else (g[5], g[4]))
                rec["routes"].append({"method": str(meth).upper(), "path": rp, "handler": "",
                                      "deps": [], "router": "", "line": line_of(m.start())})
            return rec

        def _cm_build(files):
            """{path: record} for every file given, and the cross-file call index."""
            idx = {}
            for path, text in files.items():
                text = text if isinstance(text, str) else ""
                ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
                rec = None
                if ext == "py" and len(text) < 3_000_000:
                    try:
                        rec = _cm_python(path, text)
                    except Exception:
                        rec = None
                if rec is None:
                    fam = _CM_FAMILY.get(ext) or ("rb" if ext == "py" else None)
                    if fam and len(text) < 3_000_000:
                        try:
                            rec = _cm_generic(path, text, fam)
                        except Exception:
                            rec = None
                if rec is None:
                    rec = {"lang": "", "lines": text.count("\n") + 1, "symbols": [], "routes": [],
                           "imports": {}, "wiring": [], "router_deps": {}}
                idx[path] = rec

            # module name -> file, by every dotted suffix that is unique
            mods = {}
            for path in idx:
                if not path.endswith(".py"):
                    continue
                parts = path[:-3].split("/")
                if parts[-1] == "__init__":
                    parts = parts[:-1]
                for i in range(len(parts)):
                    mods.setdefault(".".join(parts[i:]), []).append(path)
            mod_file = {k: v[0] for k, v in mods.items() if len(v) == 1}
            defs = {}                              # bare name -> [(path, qual)]
            for path, rec in idx.items():
                for s in rec["symbols"]:
                    defs.setdefault(s["name"], []).append((path, s["qual"]))
            quals = {path: {s["qual"] for s in rec["symbols"]} for path, rec in idx.items()}

            def resolve(path, rec, ch):
                """A call chain -> (file, qualified name) in another file, or None."""
                if not ch or ch[0] in ("self", "cls", "?", "super"):
                    return None
                head = rec["imports"].get(ch[0])
                if head:
                    mod, attr = head
                    if attr is None:                       # import a.b as z; z.c.f()
                        for cut in range(len(ch) - 1, 0, -1):
                            f = mod_file.get(".".join((mod,) + ch[1:cut]))
                            if f and f != path:
                                q = ".".join(ch[cut:])
                                return (f, q) if q in quals[f] else None
                        return None
                    f = mod_file.get(mod + "." + attr)     # from a import module
                    if f and f != path and len(ch) > 1:
                        q = ".".join(ch[1:])
                        return (f, q) if q in quals[f] else None
                    f = mod_file.get(mod)
                    if f and f != path:
                        q = ".".join((attr,) + ch[1:])
                        if q in quals[f]:
                            return (f, q)
                        return (f, attr) if attr in quals[f] else None
                    return None
                name = ch[-1]
                if len(ch) == 1 and (name in quals[path] or any(d[0] == path for d in defs.get(name, []))):
                    return None                            # same file
                if rec["lang"] != "py" or len(ch) > 1:
                    # By name alone: only a long, uncommon name declared in exactly
                    # one other file. Pattern-read languages get the stricter length.
                    if len(name) >= (6 if rec["lang"] == "py" else 9) and name.lower() not in _CM_COMMON:
                        cands = [d for d in defs.get(name, []) if d[0] != path]
                        if len(cands) == 1 and not any(d[0] == path for d in defs.get(name, [])):
                            return cands[0]
                return None

            # AUTHENTICATION IN THE HANDLER BODY. A function that some route
            # uses as a dependency is a dependency function; a handler that
            # calls one directly (passthrough routes may call
            # user_api_key_auth with a key from the query string) is noted,
            # so it is not read as a route with no check.
            def _dep_name(d):
                # "user_api_key_auth", "auth.user_api_key_auth", "RoleChecker([...])"
                nm = str(d).strip().split("(", 1)[0].split(".")[-1].strip()
                return nm if re.match(r"^[A-Za-z_]\w*$", nm) else ""

            dep_fns = set()
            for rec in idx.values():
                for r in rec["routes"]:
                    dep_fns.update(_dep_name(d) for d in r["deps"])
                for ds in rec.get("router_deps", {}).values():
                    dep_fns.update(_dep_name(d) for d in ds)
            dep_fns.discard("")
            for rec in idx.values():
                by_qual = {s["qual"]: s for s in rec["symbols"]}
                for r in rec["routes"]:
                    sym = by_qual.get(r.get("handler") or "") or {}
                    have = {_dep_name(d) for d in r["deps"]}
                    body = []
                    for ch in sym.get("calls", []):
                        if ch and ch[-1] in dep_fns and ch[-1] not in have and ch[-1] not in body:
                            body.append(ch[-1])
                    r["body_deps"] = body

            callers = {}                                   # (file, qual) -> [(file, qual)]
            for path, rec in idx.items():
                for s in rec["symbols"]:
                    out = []
                    for ch in s["calls"]:
                        tgt = resolve(path, rec, ch)
                        if tgt and tgt not in out:
                            out.append(tgt)
                            callers.setdefault(tgt, [])
                            if (path, s["qual"]) not in callers[tgt]:
                                callers[tgt].append((path, s["qual"]))
                    s["xcalls"] = out
            return {"files": idx, "callers": callers}

        def _cm_short(path):
            return path.rsplit("/", 1)[-1]

        def _cm_routes(cm, paths, max_chars):
            """Entry points, grouped by file, capped; then per-file counts."""
            lines, rest = [], {}
            used = 0
            for p in paths:
                rts = cm["files"].get(p, {}).get("routes", [])
                if not rts:
                    continue
                head = f"{p}:"
                if used + len(head) + 40 > max_chars:
                    rest[p] = len(rts)
                    continue
                lines.append(head)
                used += len(head) + 1
                for i, r in enumerate(rts):
                    ln = (f"  {r['method']} {r['path']}"
                          + (f" -> {r['handler']}" if r["handler"] else f" (line {r['line']})")
                          + (f" [{', '.join(r['deps'])}]" if r["deps"] else "")
                          + (f" [calls {', '.join(r['body_deps'])} in its body]"
                             if r.get("body_deps") else ""))
                    if used + len(ln) + 1 > max_chars:
                        rest[p] = len(rts) - i
                        break
                    lines.append(ln)
                    used += len(ln) + 1
            if rest:
                more = ", ".join(f"{_cm_short(p)} ({n})" for p, n in list(rest.items())[:30])
                lines.append(f"(and {sum(rest.values())} more route(s) in: {more}"
                             + (" ..." if len(rest) > 30 else "") + ")")
            return "\n".join(lines)

        def _cm_card(cm, path, level, max_syms=400):
            """One file at one level of detail: 'names' or 'full'."""
            rec = cm["files"].get(path)
            if not rec:
                return ""
            syms = rec["symbols"]
            head = f"### {path} ({rec['lines']:,} lines)"
            if not syms and not rec["routes"]:
                return head
            if level == "names":
                cls = [s["name"] for s in syms if s["kind"] == "class"]
                fns = [s["name"] for s in syms if s["kind"] == "def"]
                out = [head]
                if rec["routes"]:
                    rts = [f"{r['method']} {r['path']}" for r in rec["routes"]]
                    out.append("routes: " + ", ".join(rts[:12]) + (f" (+{len(rts) - 12})" if len(rts) > 12 else ""))
                if cls:
                    out.append("classes: " + ", ".join(cls[:15]) + (f" (+{len(cls) - 15})" if len(cls) > 15 else ""))
                if fns:
                    out.append("functions: " + ", ".join(fns[:25]) + (f" (+{len(fns) - 25})" if len(fns) > 25 else ""))
                return "\n".join(out)
            out = [head]
            for w in rec["wiring"][:8]:
                out.append("wiring: " + w)
            for s in syms[:max_syms]:
                ln = ("  - " if s["parent"] else "- ") + s["sig"] + f"  L{s['start']}-{s['end']}"
                if s["route"]:
                    ln += f"  [{s['route']}]"
                if s["doc"]:
                    ln += "  -- " + s["doc"]
                xc = s.get("xcalls") or []
                if xc:
                    ln += "  calls " + ", ".join(f"{_cm_short(f)}:{q}" for f, q in xc[:6]) + (
                        f" (+{len(xc) - 6})" if len(xc) > 6 else "")
                cb = cm["callers"].get((path, s["qual"])) or []
                if cb:
                    fs = list(dict.fromkeys(_cm_short(f) for f, _ in cb))
                    ln += "  called from " + ", ".join(fs[:5]) + (f" (+{len(fs) - 5})" if len(fs) > 5 else "")
                out.append(ln)
            if len(syms) > max_syms:
                out.append(f"  (+{len(syms) - max_syms} more)")
            return "\n".join(out)

        def _cm_render(cm, focus, others, budget_chars, one_line):
            """The map for a prompt, at most budget_chars long.

            Entry points first (the same for every bundle of a domain, so they
            stay in the shared prefix; at most a quarter of the budget). Then
            the files of `focus` in order, most important first, in three
            bands: signatures and callers for the first ones (up to half of
            what is left), names of functions and classes for the next ones,
            and one line each for the rest, followed by one line per file in
            `others`. one_line(path) gives that line.

            It used to give every focus file its names before any file got
            signatures: with 180 selected files the names alone
            filled the budget, and no file had a signature in the map.
            """
            head = ("How to read this map: it was extracted from the source by a program, not a "
                    "model. `name(params) -> return  Lstart-end` is a declaration; `calls` and "
                    "`called from` name declarations in other files of this audit.\n"
                    "THE MAP LISTS WHAT THE PROGRAM FOUND, AND IS NOT EVIDENCE OF ABSENCE. A "
                    "route with nothing in brackets is not a route without authentication or "
                    "authorization: a check may be applied by middleware, by "
                    "`include_router(..., dependencies=...)`, inside the handler, or centrally "
                    "inside the authentication dependency itself (a gate that allows or denies "
                    "by route and role). Never cite this map as evidence that a control is "
                    "missing. Report a missing control only when the source you were shown "
                    "establishes it; otherwise answer INCONCLUSIVE and name what you would "
                    "need to read.\n\n")
            parts = [head]
            used = len(head)
            rt = _cm_routes(cm, list(focus) + [p for p in others if p not in set(focus)],
                            int(budget_chars * 0.25))
            if rt:
                blk = ("### Entry points (method, path, handler, [dependencies found on the "
                       "route or its router], and dependency functions the handler calls itself)\n"
                       + rt + "\n\n")
                parts.append(blk)
                used += len(blk)
            room = max(0, budget_chars - used - 120)
            level, cards = {}, []
            full_room = int(room * 0.5)
            k = 0
            # Band 1: signatures. A card larger than a quarter of its band is
            # cut to fewer declarations rather than skipped.
            while k < len(focus) and full_room > 400:
                p = focus[k]
                c = _cm_card(cm, p, "full", max_syms=60)
                if len(c) > full_room // 4 and len(c) > 1600:
                    c = _cm_card(cm, p, "full", max_syms=20)
                if len(c) + 2 > full_room:
                    break
                cards.append(c)
                level[p] = "full"
                full_room -= len(c) + 2
                room -= len(c) + 2
                k += 1
            # Band 2: names, while room is left for one line per remaining
            # focus file (at most half of what is left): a file the
            # selector picked is never dropped from the map for want of room.
            _ol = {p: _cm_clip(f"- {p}: {one_line(p)}", len(p) + 100) for p in focus[k:]}
            rest_lines = sum(len(v) + 1 for v in _ol.values())
            _cap = room // 2                 # fixed here, not re-taken as room shrinks
            while k < len(focus):
                p = focus[k]
                c = _cm_card(cm, p, "names")
                if len(c) + 2 > room - min(rest_lines, _cap):
                    break
                cards.append(c)
                level[p] = "names"
                room -= len(c) + 2
                rest_lines -= len(_ol[p]) + 1
                k += 1
            if cards:
                body = "\n\n".join(cards)
                parts.append(body + "\n\n")
                used += len(body) + 2
            # Band 3: one line each, the rest of focus first, then others.
            tail = []
            left = budget_chars - used - 80
            shown = 0
            for p in list(focus[k:]) + list(others):
                ln = _ol.get(p) or _cm_clip(f"- {p}: {one_line(p)}", len(p) + 100)
                if len(ln) + 1 > left:
                    break
                tail.append(ln)
                left -= len(ln) + 1
                shown += 1
            if tail:
                parts.append("### Other files in scope (one line each)\n" + "\n".join(tail) + "\n")
            n_rest = len(focus) - k + len(others)
            stats = {"full": sum(1 for v in level.values() if v == "full"),
                     "names": sum(1 for v in level.values() if v == "names"),
                     "lines": shown, "unlisted": n_rest - shown}
            return "".join(parts), stats

        def _cm_parts(cm, path, text, max_part_lines=400, min_lines=20):
            """Cut a file into parts at declaration boundaries.

            A part is a top-level function or class (a class longer than
            max_part_lines is cut at its methods) or the lines between them;
            neighbours shorter than min_lines are joined, so a file is a few
            dozen parts and not hundreds. Every line is in exactly one part.
            Returns [{"start", "end", "label", "kind", "doc", "quals"}].
            """
            rec = cm["files"].get(path) or {}
            total = text.count("\n") + 1
            marks = []
            for s in rec.get("symbols", []):
                if s["parent"]:
                    continue
                end = max(s["start"], min(s["end"] or s["start"], total))
                if s["kind"] == "class" and end - s["start"] + 1 > max_part_lines:
                    kids = [k for k in rec["symbols"] if k["parent"] == s["name"]
                            and s["start"] < k["start"] <= end]
                    if kids:
                        marks.append((s["start"], kids[0]["start"] - 1, s["sig"], "class head", s["doc"]))
                        for i, k in enumerate(kids):
                            k_end = (kids[i + 1]["start"] - 1) if i + 1 < len(kids) else end
                            marks.append((k["start"], k_end, f"{s['name']}.{k['sig']}"
                                          + (f" [{k['route']}]" if k["route"] else ""), "method", k["doc"]))
                        continue
                label = s["sig"] + (f" [{s['route']}]" if s["route"] else "")
                if s["kind"] == "class":
                    meth = [k["name"] + (f" [{k['route']}]" if k["route"] else "")
                            for k in rec["symbols"] if k["parent"] == s["name"]]
                    if meth:
                        label += ": " + ", ".join(meth[:14]) + (f" (+{len(meth) - 14})" if len(meth) > 14 else "")
                marks.append((s["start"], end, label, s["kind"], s["doc"]))
            marks.sort()
            raw, at = [], 1
            for st, en, label, kind, dc in marks:
                if st < at:            # overlapping spans from pattern matching: skip
                    continue
                if st > at:
                    raw.append({"start": at, "end": st - 1, "label": "", "kind": "module", "doc": ""})
                raw.append({"start": st, "end": en, "label": label, "kind": kind, "doc": dc})
                at = en + 1
            if at <= total:
                raw.append({"start": at, "end": total, "label": "", "kind": "module", "doc": ""})
            raw = [p for p in raw if p["end"] >= p["start"]]
            parts, grp = [], []

            def flush():
                if not grp:
                    return
                named = [g for g in grp if g["label"]]
                if len(named) == 1:
                    label, kind, dc = named[0]["label"], named[0]["kind"], named[0]["doc"]
                elif named:
                    label = "; ".join(_cm_clip(g["label"], 70) for g in named[:4]) + (
                        f"; +{len(named) - 4} more" if len(named) > 4 else "")
                    kind, dc = "group", ""
                else:
                    label, kind, dc = "module-level code", "module", ""
                parts.append({"start": grp[0]["start"], "end": grp[-1]["end"], "label": label,
                              "kind": kind, "doc": dc})
                grp.clear()
            for p in raw:
                grp.append(p)
                if grp[-1]["end"] - grp[0]["start"] + 1 >= min_lines:
                    flush()
            if grp:
                if parts and grp[-1]["end"] - grp[0]["start"] + 1 < min_lines and not any(g["label"] for g in grp):
                    parts[-1]["end"] = grp[-1]["end"]
                    grp.clear()
                else:
                    flush()
            for p in parts:
                p["quals"] = [s["qual"] for s in rec.get("symbols", [])
                              if p["start"] <= s["start"] <= p["end"]]
            return parts

        def _cm_expand(cm, path, parts, keep, max_lines=80, share=0.5):
            """Add the short same-file functions the kept parts call, one step."""
            rec = cm["files"].get(path) or {}
            by_qual = {}
            for i, p in enumerate(parts):
                for q in p.get("quals", []):
                    by_qual[q] = i
            syms = {s["qual"]: s for s in rec.get("symbols", [])}
            kept_lines = sum(parts[i]["end"] - parts[i]["start"] + 1 for i in keep) or 1
            room = int(kept_lines * share)
            add = []
            for i in sorted(keep):
                for q in parts[i].get("quals", []):
                    s = syms.get(q)
                    for ch in (s or {}).get("calls", []):
                        tgt = None
                        if len(ch) == 1:
                            tgt = ch[0]
                        elif len(ch) == 2 and ch[0] in ("self", "cls") and s["parent"]:
                            tgt = s["parent"] + "." + ch[1]
                        j = by_qual.get(tgt)
                        if j is None or j in keep or j in add:
                            continue
                        n = parts[j]["end"] - parts[j]["start"] + 1
                        if n <= max_lines and n <= room:
                            add.append(j)
                            room -= n
            return set(keep) | set(add), len(add)

        def _cm_listing(path, text, parts, signals, first=1):
            """The numbered list of a file's parts shown to the selector. The
            pattern matches are kept on each part, so a second listing of the
            same parts (renumbered for its chunk) costs nothing."""
            lines = text.split("\n")
            out = [f"### {path} ({len(lines):,} lines)"]
            for k, p in enumerate(parts):
                if "tags" not in p:
                    body = "\n".join(lines[p["start"] - 1:p["end"]])
                    p["tags"] = [n for n, rx in signals if rx.search(body)][:5]
                ln = f"{first + k}. L{p['start']}-{p['end']}  {_cm_clip(p['label'], 220)}"
                if p["doc"]:
                    ln += "  -- " + _cm_clip(p["doc"], 110)
                if p["tags"]:
                    ln += "  [has " + ", ".join(p["tags"]) + "]"
                out.append(ln)
            return "\n".join(out)

        def _cm_slice(text, parts, keep):
            """The kept parts' source with line markers, and a line for each gap
            naming what was left out."""
            lines = text.split("\n")
            out, gap = [], []

            def flush():
                if gap:
                    names = [g["label"] for g in gap if g["kind"] != "module" and g["label"]]
                    out.append(f"# [lines {gap[0]['start']}-{gap[-1]['end']} not shown"
                               + (": " + "; ".join(_cm_clip(n, 70) for n in names[:8])
                                  + (f"; +{len(names) - 8} more" if len(names) > 8 else "") if names else "")
                               + "]")
                    gap.clear()
            for i, p in enumerate(parts):
                if i in keep:
                    flush()
                    out.append(f"# [lines {p['start']}-{p['end']}]")
                    out.append("\n".join(lines[p["start"] - 1:p["end"]]))
                else:
                    gap.append(p)
            flush()
            return "\n".join(out)

        def _cm_split(text, cut_lines, fits):
            """Split text that is too large for one prompt into consecutive line
            ranges that each satisfy fits(text): cut at one of cut_lines (1-based
            line numbers where a declaration starts) where possible, at a blank
            line when one declaration alone is too large, at any line as the last
            resort. Returns [(start_line, end_line)], covering every line once."""
            lines = text.split("\n")
            n = len(lines)
            cuts = sorted({c for c in cut_lines if 1 < c <= n})
            blank = [i + 1 for i, l in enumerate(lines) if not l.strip() and i > 0]
            ranges, at = [], 1
            while at <= n and len(ranges) < 5000:
                if fits("\n".join(lines[at - 1:])):
                    ranges.append((at, n))
                    break
                best = None
                for pool in (cuts, blank, None):
                    cand = [c for c in pool if c > at] if pool is not None else list(range(at + 1, n + 1))
                    lo, hi = 0, len(cand) - 1
                    while lo <= hi:
                        mid = (lo + hi) // 2
                        if fits("\n".join(lines[at - 1:cand[mid] - 1])):
                            best = cand[mid]
                            lo = mid + 1
                        else:
                            hi = mid - 1
                    if best:
                        break
                if not best:                 # one line alone does not fit: take it anyway
                    best = at + 1
                ranges.append((at, best - 1))
                at = best
            return ranges

        def _cm_called(cm, paths, exclude, files, budget_chars, body_lines=30, ranges=None):
            """What the given files call in OTHER files: signature, description,
            and the body when it is short. For following a call out of a batch.
            ranges = {path: [(first_line, last_line), ...]} limits a file to the
            declarations that start inside those lines (a file shown in part)."""
            cnt = {}
            for p in paths:
                rg = (ranges or {}).get(p)
                for s in cm["files"].get(p, {}).get("symbols", []):
                    if rg and not any(a <= s["start"] <= b for a, b in rg):
                        continue
                    for tgt in s.get("xcalls") or []:
                        if tgt[0] not in exclude:
                            cnt[tgt] = cnt.get(tgt, 0) + 1
            # most-called first: a helper used all over these files matters most
            want = sorted(cnt, key=lambda t: (-cnt[t], t))
            out, used, shown = [], 0, 0
            for f, q in want:
                sym = next((s for s in cm["files"][f]["symbols"] if s["qual"] == q), None)
                if not sym:
                    continue
                blk = (f"`{f}` " + (sym["parent"] + "." if sym["parent"] else "") + sym["sig"]
                       + f"  L{sym['start']}-{sym['end']}")
                if sym["doc"]:
                    blk += "\n  " + sym["doc"]
                n = sym["end"] - sym["start"] + 1
                if 0 < n <= body_lines and isinstance(files.get(f), str):
                    src = "\n".join(files[f].split("\n")[sym["start"] - 1:sym["end"]])
                    blk += "\n```\n" + src + "\n```"
                elif sym.get("xcalls"):
                    blk += "\n  calls " + ", ".join(f"{_cm_short(a)}:{b}" for a, b in sym["xcalls"][:8])
                if used + len(blk) + 2 > budget_chars:
                    continue
                out.append(blk)
                used += len(blk) + 2
                shown += 1
            return "\n\n".join(out), shown, len(want)

        # WHICH INVENTORY. The model inventory answers ~15 lines per file,
        # and the prompt has room for about 24k tokens of it: past a hundred
        # or so files it is cut from the tail, so most of what the model
        # wrote is never read. Above ASVS_AUDIT_INVENTORY_AUTO_MAX_FILES
        # (default 150) the code map above takes its place; at or below it
        # the model inventory runs as before, so small repositories are
        # audited exactly as they were.
        #   ASVS_AUDIT_INVENTORY_MODE = auto (default) | static | llm
        _inv_mode = (os.environ.get("ASVS_AUDIT_INVENTORY_MODE") or "auto").strip().lower()
        if _inv_mode not in ("auto", "llm", "static"):
            print(f"  ASVS_AUDIT_INVENTORY_MODE must be auto, static or llm "
                  f"(got {_inv_mode!r}); using auto", flush=True)
            _inv_mode = "auto"
        try:
            _inv_auto_files = int(os.environ.get("ASVS_AUDIT_INVENTORY_AUTO_MAX_FILES") or 150)
        except ValueError:
            _inv_auto_files = 150
        _n_primary = sum(1 for _p in sorted_relevant if _p not in supplemental_keys)
        _static_inv = _inv_mode == "static" or (_inv_mode == "auto" and _n_primary > _inv_auto_files)
        _cm_state = {}
        _sel_pos = {}              # path -> (place in its chunk's answer, chunk)

        def _code_map():
            """The code map of this bundle's files, built on first use."""
            if "cm" not in _cm_state:
                try:
                    _cm_state["cm"] = _cm_build(relevant_files)
                    _recs = _cm_state["cm"]["files"]
                    print(f"[bundle {bundle_label}] code map: {len(_recs)} file(s), "
                          f"{sum(len(r['symbols']) for r in _recs.values()):,} declaration(s), "
                          f"{sum(len(r['routes']) for r in _recs.values()):,} route(s), "
                          f"{len(_cm_state['cm']['callers']):,} function(s) called across files",
                          flush=True)
                except Exception as _ce:
                    print(f"[bundle {bundle_label}] WARN: code map failed "
                          f"({type(_ce).__name__}: {str(_ce)[:160]}); continuing without it",
                          flush=True)
                    _cm_state["cm"] = {"files": {}, "callers": {}}
            return _cm_state["cm"]

        # =============================================================
        # CENTRAL CONTROLS, AND CHECKING "IT IS MISSING"
        # =============================================================
        # In a large repository the control that protects a route is rarely in
        # the file that declares it. On a 17k-file gateway (2026-12-18) all three
        # High findings said an admin check was missing from a handler; the
        # check is in the one authentication dependency every route shares,
        # three calls down, in files no batch was shown. Two things follow:
        #
        #   _central_section()  the source of the functions these files' routes
        #                       and callers all go through, in every prompt
        #   _verify_sections()  a finding that says something is missing is
        #                       checked against the source around it before it
        #                       is kept
        #
        # Both read the source namespace directly, so they can follow a call
        # into a file the bundle was never given.
        _SEC_NAME = re.compile(
            r"auth|permission|access|allow|role|admin|verif|valid|csrf|origin|tenant|scope|guard|"
            r"limit|saniti|escap|owner|privile|session|token|signature|redact|mask|acl|polic|"
            r"route_check|check", re.I)
        _TESTISH = re.compile(r"(^|/)(tests?|testing|__tests__|spec|fixtures?|examples?|docs?|cookbook)/|"
                              r"(^|/)(test_[^/]*|[^/]*_test)\.\w+$|\.(test|spec)\.\w+$", re.I)
        _rs = {"keys": None, "text": {}, "rec": {}, "suffix": None, "names": None, "lits": {}}

        def _rs_keys():
            """Every file of the audited source, not only this bundle's."""
            if _rs["keys"] is None:
                _ks = []
                try:
                    if namespaces:
                        _ks = [k for k in (data_store.use_namespace(namespaces[0]).list_keys() or [])
                               if not should_skip_file(k)]
                except Exception as _e:
                    print(f"[bundle {bundle_label}] WARN: could not list the source "
                          f"({type(_e).__name__}: {str(_e)[:120]})", flush=True)
                _rs["keys"] = set(_ks) | set(relevant_files)
            return _rs["keys"]

        def _rs_text(path):
            if path in relevant_files:
                _v = relevant_files[path]
                return _v if isinstance(_v, str) else ""
            if path not in _rs["text"]:
                _v = ""
                if path in _rs_keys():
                    try:
                        _v = data_store.use_namespace(namespaces[0]).get(path)
                    except Exception:
                        _v = ""
                _rs["text"][path] = _v if isinstance(_v, str) else ""
            return _rs["text"][path]

        def _rs_rec(path):
            """The code-map record of any source file, read when first asked for."""
            _in = _code_map()["files"].get(path)
            if _in is not None:
                return _in
            if path not in _rs["rec"]:
                _t = _rs_text(path)
                _r = None
                _ext = path.rsplit(".", 1)[-1].lower()
                if _t and len(_t) < 3_000_000:
                    try:
                        _r = _cm_python(path, _t) if _ext == "py" else (
                            _cm_generic(path, _t, _CM_FAMILY[_ext]) if _ext in _CM_FAMILY else None)
                    except Exception:
                        _r = None
                _rs["rec"][path] = _r or {"lang": "", "lines": 0, "symbols": [], "routes": [],
                                          "imports": {}, "stars": [], "wiring": [], "router_deps": {}}
            return _rs["rec"][path]

        def _rs_module(mod):
            """A dotted module name -> its file, when exactly one matches."""
            if not mod:
                return None
            if _rs["suffix"] is None:
                _sx = {}
                for _p in _rs_keys():
                    if _p.endswith(".py"):
                        _q = _p[:-3].split("/")
                        if _q[-1] == "__init__":
                            _q = _q[:-1]
                        for _i in range(len(_q)):
                            _sx.setdefault(".".join(_q[_i:]), []).append(_p)
                _rs["suffix"] = _sx
            _hit = _rs["suffix"].get(mod) or []
            return _hit[0] if len(_hit) == 1 else None

        def _rs_sym(path, qual):
            # The last of several is the implementation: @overload stubs come first.
            return next((s for s in reversed(_rs_rec(path)["symbols"]) if s["qual"] == qual), None)

        def _rs_find(path, chain, owner="", depth=0):
            """Where a name used in `path` is declared: (file, qualified name), or None."""
            if not chain or depth > 3:
                return None
            _rec = _rs_rec(path)
            if chain[0] in ("self", "cls"):
                if owner and len(chain) == 2 and _rs_sym(path, owner + "." + chain[1]):
                    return (path, owner + "." + chain[1])
                return None
            _q = ".".join(chain)
            if _rs_sym(path, _q):
                return (path, _q)
            _imp = _rec["imports"].get(chain[0])
            if _imp:
                _mod, _attr = _imp
                if _attr is None:
                    for _cut in range(len(chain) - 1, 0, -1):
                        _f = _rs_module(".".join((_mod,) + tuple(chain[1:_cut])))
                        if _f and _rs_sym(_f, ".".join(chain[_cut:])):
                            return (_f, ".".join(chain[_cut:]))
                    return None
                _f = _rs_module(_mod + "." + _attr)
                if _f and len(chain) > 1 and _rs_sym(_f, ".".join(chain[1:])):
                    return (_f, ".".join(chain[1:]))
                _f = _rs_module(_mod)
                if _f and _f != path:
                    return _rs_find(_f, (_attr,) + tuple(chain[1:]), "", depth + 1)
                return None
            for _mod in _rec.get("stars") or []:
                _f = _rs_module(_mod)
                if _f and _f != path and _rs_sym(_f, _q):
                    return (_f, _q)
            if _rec["lang"] != "py" and len(chain) == 1 and len(chain[0]) >= 9:
                _c = [(p, s["qual"]) for p, r in _code_map()["files"].items()
                      for s in r["symbols"] if s["name"] == chain[0]]
                if len(_c) == 1:
                    return _c[0]
            return None

        def _rs_calls(path, qual):
            """What a declaration calls, resolved to (file, qualified name), in order."""
            _s = _rs_sym(path, qual)
            _out = []
            for _ch in (_s or {}).get("calls", []):
                _t = _rs_find(path, _ch, (_s or {}).get("parent") or "")
                if _t and _t != (path, qual) and _t not in _out:
                    _out.append(_t)
            return _out

        def _rs_source(path, qual, max_chars, keep=(), brief=False):
            """The source of one declaration, with line numbers. A long one is
            cut to its opening, and every raise, rejection and call to a name
            in `keep`, each under the conditions it sits in; what was left out
            is said. brief leaves out the docstring and comment lines."""
            _s = _rs_sym(path, qual)
            if not _s:
                return ""
            _ls = _rs_text(path).split("\n")[_s["start"] - 1:_s["end"]]
            _doc = set()
            if brief:
                _q = None
                for _i, _l in enumerate(_ls):
                    _t = _l.strip()
                    if _q:
                        _doc.add(_i)
                        if _q in _t:
                            break
                    elif _i and _t.startswith(('"""', "'''")):
                        _doc.add(_i)
                        _q = _t[:3]
                        if _q in _t[3:]:
                            break
                    elif _i and re.match(r"(if|for|while|try|return|with|raise)\b", _t):
                        break
                _doc |= {_i for _i, _l in enumerate(_ls) if _l.lstrip().startswith(("#", "//")) or not _l.strip()}
            _head = f"### `{path}` {_s['qual']}  L{_s['start']}-{_s['end']}\n"
            _num = [f"{_s['start'] + i:>5} {l.rstrip()}" for i, l in enumerate(_ls)]
            _full = "\n".join(l for i, l in enumerate(_num) if i not in _doc)
            if len(_full) <= max_chars:
                return _head + "```\n" + _full + "\n```"
            _ind = [len(l) - len(l.lstrip()) if l.strip() else 10**6 for l in _ls]
            _hit = re.compile(r"\braise\b|\b\w*_?raise_\w+\s*\(|\bthrow\b|\breturn (?:False|None|Err|nil)\b|HTTPException|"
                              r"\b40[13]\b|panic!"
                              + ("|" + "|".join(r"\b" + re.escape(k) + r"\s*\(" for k in keep) if keep else ""))
            _show, _used = set(), 0
            _open = 0
            while _open < len(_ls) and _used < max_chars * 0.25:
                if _open not in _doc:
                    _show.add(_open)
                    _used += len(_num[_open]) + 1
                _open += 1
            for _i, _l in enumerate(_ls):
                if _i < _open or _l.lstrip().startswith(("#", "//")) or not _hit.search(_l):
                    continue
                _want, _lvl = [_i, _i + 1, _i + 2], _ind[_i]
                for _j in range(_i - 1, 0, -1):
                    if _ind[_j] < _lvl:
                        _lvl = _ind[_j]
                        _want.append(_j)
                        if len(_want) >= 6 or not _lvl:
                            break
                _new = [w for w in _want if w < len(_ls) and w not in _show]
                _cost = sum(len(_num[w]) + 1 for w in _new)
                if _used + _cost > max_chars:
                    break
                _show.update(_new)
                _used += _cost
            _out, _prev = [], -1
            for _i in sorted(_show):
                _skip = sum(1 for x in range(_prev + 1, _i) if x not in _doc)
                if _skip:
                    _out.append(f"      ... {_skip} line(s) not shown")
                _out.append(_num[_i])
                _prev = _i
            if _prev < len(_ls) - 1:
                _out.append(f"      ... {len(_ls) - 1 - _prev} line(s) not shown")
            return _head + "```\n" + "\n".join(_out) + "\n```"

        # WHICH FUNCTIONS ARE CENTRAL. First, what this bundle's routes
        # declare as dependencies, by how many routes use each. Then, whatever
        # is called from many files and is named like a check. From each, the
        # checks it calls, up to three steps in.
        #   ASVS_CENTRAL_CONTROLS = always (default) | auto (when the code map
        #   is the inventory, i.e. above 150 files) | off
        #   ASVS_CENTRAL_CONTROLS_TOKENS = most tokens for it (7000)
        _central = {"fns": [], "text": "", "uses": {}}
        _cen_mode = (os.environ.get("ASVS_CENTRAL_CONTROLS") or "always").strip().lower()
        _cen_on = (_cen_mode in ("always", "true", "on", "1")
                   or (_cen_mode not in ("off", "false", "no", "0") and _static_inv))
        try:
            _cen_max = int(os.environ.get("ASVS_CENTRAL_CONTROLS_TOKENS") or 7000)
        except ValueError:
            _cen_max = 7000

        def _find_central(max_fns=14):
            _cm = _code_map()
            _uses = {}
            for _p, _r in _cm["files"].items():
                for _rt in _r["routes"]:
                    for _d in list(_rt["deps"]) + list(_rt.get("body_deps") or []):
                        _nm = str(_d).split("(", 1)[0].strip()
                        if re.match(r"^[A-Za-z_][\w.]*$", _nm):
                            _t = _rs_find(_p, tuple(_nm.split(".")))
                            if _t:
                                _uses[_t] = _uses.get(_t, 0) + 1
            _seeds = sorted((t for t in _uses if _uses[t] >= 3), key=lambda t: (-_uses[t], t))[:3]
            _wide = {}
            for _t, _cs in _cm["callers"].items():
                _files = {c[0] for c in _cs if not _TESTISH.search(c[0])}
                if len(_files) >= 5 and _SEC_NAME.search(_t[1].split(".")[-1]) \
                        and not _TESTISH.search(_t[0]):
                    _wide[_t] = len(_files)
            _seeds2 = [t for t in sorted(_wide, key=lambda t: (-_wide[t], t)) if t not in _seeds][:4]
            # Everything the dependencies call that is named like a check, eight
            # steps in: on a 17k-file gateway the rule "only admins reach this route" is
            # six calls below the dependency the routes declare.
            _from, _depth, _lvl = {t: None for t in _seeds}, {t: 0 for t in _seeds}, list(_seeds)
            for _d in range(1, 9):
                _next = []
                for _t in _lvl:
                    for _c in _rs_calls(*_t):
                        _sy = _rs_sym(*_c)
                        if (_c in _from or not _sy or _sy["kind"] == "class" or _TESTISH.search(_c[0])
                                or not _SEC_NAME.search(_c[1].split(".")[-1])):
                            continue
                        _from[_c], _depth[_c] = _t, _d
                        _next.append(_c)
                _lvl = _next
                if not _lvl or len(_from) > 600:
                    break

            def _rejects(t):
                _sy = _rs_sym(*t)
                return bool(_sy and _sy["kind"] != "class" and re.search(
                    r"\braise\b|\bthrow\b|\b40[13]\b|\breturn False\b",
                    "\n".join(_rs_text(t[0]).split("\n")[_sy["start"] - 1:_sy["end"]])))

            def _weight(t):
                """How much a function decides who gets in: how often it
                rejects, and whether it does so by role, permission or path."""
                _sy = _rs_sym(*t)
                _tx = "\n".join(l for l in _rs_text(t[0]).split("\n")[_sy["start"] - 1:_sy["end"]]
                                if not l.lstrip().startswith(("#", "//")))
                _rej = len(re.findall(r"\braise\b(?!\s*$)|\b\w*_?raise_\w+\s*\(|\bthrow\b|\b40[13]\b|FORBIDDEN|UNAUTHORIZED", _tx))
                if not _rej:
                    return 0.0
                _by = sum(bool(re.search(x, _tx, re.I)) for x in
                          (r"\brole|_role|admin", r"permission|allowed_|allowlist|whitelist", r"\broute\b|\bpath\b"))
                _nm = t[1].split(".")[-1]
                _nb = sum(bool(re.search(x, _nm, re.I)) for x in
                          (r"route|path", r"role|admin|permission|allow|access|authoriz", r"check|verif|valid|guard|enforce"))
                return min(_rej, 6) + 2.5 * _by + 2.0 * _nb - 0.5 * _depth[t]
            _order = list(_seeds)
            _order += sorted((t for t in _from if t not in _seeds and _weight(t) > 6),
                             key=lambda t: (-_weight(t), t))[:max_fns - len(_seeds2) - len(_seeds)]
            _order += [t for t in _seeds2 if t not in _order and _rejects(t)]
            return _order[:max_fns], _uses, _wide, _from, set(_seeds)

        def _central_section(max_tokens):
            """The central controls as a prompt section, or ""."""
            try:
                _fns, _uses, _wide, _from, _seeds = _find_central()
            except Exception as _e:
                print(f"[bundle {bundle_label}] WARN: central controls not found "
                      f"({type(_e).__name__}: {str(_e)[:160]})", flush=True)
                return ""
            _central["fns"], _central["uses"] = _fns, _uses
            if not _fns:
                return ""
            _names = [f[1].split(".")[-1] for f in _fns]
            _budget = int(max_tokens * 3.0)
            _head = ("\n\n## Central Controls (source, found by a program)\n\n"
                     "Many of the routes and functions in this codebase go through the functions "
                     "below. They are shown in every pass because the files under audit usually do "
                     "not contain them. A route that declares one of them as a dependency has "
                     "whatever checks it performs, including checks on the route's path and the "
                     "caller's role, even though nothing in the handler mentions them. Long "
                     "functions are shortened to where they reject a request. Before writing that "
                     "a check is missing, establish that none of these performs it.\n\n")
            _parts, _used, _put = [], len(_head), []
            for _i, _t in enumerate(_fns):
                _left = _budget - _used
                if _left < 500:
                    break
                _why = (f"dependency of {_uses[_t]} route(s) in scope" if _uses.get(_t)
                        else (f"called from {_wide[_t]} files in scope" if _wide.get(_t)
                              else ""))
                _way, _x = [], _t
                while _from.get(_x):
                    _x = _from[_x]
                    _way.append(_x[1].split(".")[-1])
                if _way:
                    _why = "reached by " + " -> ".join(reversed(_way))
                _b = _rs_source(_t[0], _t[1], min(1200 if _t in _seeds else 5000, _left - 300),
                                _names, brief=True)
                if not _b or _used + len(_b) + len(_why) + 8 > _budget:
                    continue
                _l1, _, _rest = _b.partition("\n")
                _parts.append(_l1 + (f"  ({_why})" if _why else "") + "\n" + _rest)
                _used += len(_b) + len(_why) + 8
                _put.append(_t)
            _central["fns"] = _put
            if not _parts:
                return ""
            _central["text"] = _head + "\n\n".join(_parts) + "\n\n"
            print(f"[bundle {bundle_label}] central controls: {len(_parts)} function(s) shown in "
                  f"every pass, {len(_central['text']):,} chars ("
                  + ", ".join(_t[1].split('.')[-1] for _t in _put[:8]) + ")", flush=True)
            return _central["text"]

        # CHECKING A CLAIM OF ABSENCE.
        #   ASVS_VERIFY_ABSENCE = always (default) | auto (when the code map is
        #   the inventory) | off. On rai-governor @ c706a6b (2026-12-24) auto
        #   left it off for bundles under 150 files, and the three findings a
        #   control in the source settles all came from those.
        #   ASVS_VERIFY_TIER = HEAVY (default) | MEDIUM
        #   ASVS_VERIFY_MIN_SEVERITY = low (default): informational ones are
        #   kept as they are
        _ver_mode = (os.environ.get("ASVS_VERIFY_ABSENCE") or "always").strip().lower()
        _ver_on = (_ver_mode in ("always", "true", "on", "1")
                   or (_ver_mode not in ("off", "false", "no", "0") and _static_inv))
        _ver_tier = tier("MEDIUM" if (os.environ.get("ASVS_VERIFY_TIER") or "").strip().upper()
                         == "MEDIUM" else "HEAVY")
        _VER_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
        _ver_min = _VER_RANK.get((os.environ.get("ASVS_VERIFY_MIN_SEVERITY") or "low").strip().lower(), 3)
        _ver = {"memo": {}, "checked": 0, "confirmed": 0, "withdrawn": 0, "unsure": 0,
                "failed": 0, "calls": 0, "searched": 0}
        if _ver_on:
            print(f"[bundle {bundle_label}] source check: on for findings of "
                  f"{os.environ.get('ASVS_VERIFY_MIN_SEVERITY') or 'low'} and above; before a "
                  f"finding is kept it searches the whole source, looks for input cleaning, "
                  f"reads the route gate in full, "
                  f"and looks for limits and settings outside the code (check v6)", flush=True)
        _WITHDRAWN = "Withdrawn after source check"

        def _rs_name_index():
            """name -> [(file, line)] over the whole source, built once per
            bundle and only when a check asks for something that cannot be
            found by following imports. Texts are not kept."""
            if _rs["names"] is None:
                _idx = {}
                _rx = re.compile(r"(?m)^[ \t]*(?:export\s+|pub(?:\([^)]*\))?\s+|async\s+|static\s+)*"
                                 r"(?:def|class|function|fn|func|struct|const|let)\s+(\w{4,})|"
                                 r"^([A-Z_]\w{3,})\s*(?::[^=\n]+)?=")
                _ks = sorted(k for k in _rs_keys() if not _TESTISH.search(k)
                             and (k.endswith(".py") or k.rsplit(".", 1)[-1].lower() in _CM_FAMILY))
                _ns = data_store.use_namespace(namespaces[0]) if namespaces else None
                for _i in range(0, len(_ks), 200):
                    _part = _ks[_i:_i + 200]
                    try:
                        _txts = _ns.get_many(_part) if _ns else {}
                    except Exception:
                        continue
                    for _p, _t in (_txts or {}).items():
                        if not isinstance(_t, str) or len(_t) > 3_000_000:
                            continue
                        for _m in _rx.finditer(_t):
                            _l = _idx.setdefault(_m.group(1) or _m.group(2), [])
                            if len(_l) < 6:
                                _l.append((_p, _t.count("\n", 0, _m.start()) + 1))
                _rs["names"] = _idx
            return _rs["names"]

        def _rs_all():
            """The whole source, tests left out, compressed in memory: read
            once per bundle, and only when a check has to search it."""
            if _rs.get("all") is None:
                import zlib as _zlib
                _z = {}
                _ks = sorted(k for k in _rs_keys() if not _TESTISH.search(k))
                _ns = data_store.use_namespace(namespaces[0]) if namespaces else None
                for _i in range(0, len(_ks), 200):
                    _part = _ks[_i:_i + 200]
                    try:
                        _txts = dict((_ns.get_many(_part) if _ns else {}) or {})
                    except Exception:
                        _txts = {}
                    for _p in _part:
                        _t = _txts.get(_p) or relevant_files.get(_p)
                        if isinstance(_t, str) and _t and len(_t) < 1_500_000:
                            _z[_p] = _zlib.compress(_t.encode("utf-8", "replace"), 1)
                _rs["all"] = _z
            return _rs["all"]

        def _rs_search(terms, budget=12000, per_term=6):
            """Where each term is written in the source, with the lines around
            it. A term written in very many places says so and shows a few."""
            import zlib as _zlib
            _terms = []
            for _t in terms:
                _t = str(_t or "").strip().strip("`\"' ")
                if 4 <= len(_t) <= 80 and _t.lower() not in [x.lower() for x in _terms]:
                    _terms.append(_t)
            _terms = _terms[:10]
            if not _terms:
                return ""
            _hits, _low = {t: [] for t in _terms}, [t.lower() for t in _terms]
            for _p, _b in _rs_all().items():
                _tx = _zlib.decompress(_b).decode("utf-8", "replace")
                _tl = _tx.lower()
                if not any(t in _tl for t in _low):
                    continue
                _ls = None
                for _t, _l in zip(_terms, _low):
                    if _l not in _tl:
                        continue
                    _ls = _ls or _tx.split("\n")
                    _hits[_t] += [(_p, i, _ls) for i, x in enumerate(_ls) if _l in x.lower()][:40]
            _out, _used, _seen = [], 0, set()
            for _t in _terms:
                _h = _hits[_t]
                if not _h:
                    _out.append(f"`{_t}`: written nowhere in the source.")
                    continue
                # Code before comments and documents; one per file first.
                _h.sort(key=lambda h: (bool(re.match(r"\s*(#|//|\*|<!--)", h[2][h[1]])),
                                       h[0].rsplit(".", 1)[-1].lower() in ("md", "rst", "txt")))
                _first, _rest, _fs = [], [], set()
                for h in _h:
                    (_rest if h[0] in _fs else _first).append(h)
                    _fs.add(h[0])
                _lines = [f"`{_t}`: {len(_h)}{'+' if len(_h) >= 40 else ''} place(s) in {len(_fs)} file(s)."]
                for _p, _i, _ls in (_first + _rest)[:per_term if len(_h) < 40 else 2]:
                    if any((_p, j) in _seen for j in range(_i - 2, _i + 3)):
                        continue
                    _seen.add((_p, _i))
                    _lines.append(f"{_p}:{_i + 1}\n" + "\n".join(
                        f"{j + 1:>6} {_ls[j].rstrip()[:200]}"
                        for j in range(max(0, _i - 3), min(len(_ls), _i + 3))))
                _b = "\n".join(_lines)
                if _used + len(_b) > budget:
                    _b = _b[:max(0, budget - _used)]
                if _b:
                    _out.append(_b)
                    _used += len(_b)
            return "\n\n".join(_out)

        _CLIENT_SAYS = re.compile(
            r"(?i)\b(?:user|client|caller|attacker|request)[- ](?:controlled|supplied|provided)\b|"
            r"\binject(?:s|ed|ing)?\b|\bspoof|\bforg(?:e|ed|ing)\b|"
            r"\bfrom the request(?:'s)? (?:body|metadata|headers?|query)\b")
        _CLEANS = re.compile(
            r"\.pop\(|\bdel\s|\.startswith\(|\.removeprefix\(|strip_|_strip\b|sanitiz|scrub|untrusted|"
            r"\bremove|\bexclude|\bdiscard|\bforbid|\breject|\boverwrit|\bdelete\b", re.I)

        def _rs_cleaners(f, budget=9000, cap=6):
            """Where the source removes or overwrites a request value a finding
            calls client-controlled. Such a value is often cleaned once, where
            every request comes in, by its name or by the start of its name
            (a proxy may drop every client metadata key with a reserved prefix),
            far from the code that later reads it. A finding that the reader
            trusts it is wrong with that in
            place. "" when the finding makes no such claim or nothing is found."""
            import zlib as _zlib
            _tx = " ".join(str(f.get(k) or "") for k in
                           ("title", "observed", "inferred", "data_flow", "attacker"))
            if not _CLIENT_SAYS.search(_tx):
                return ""
            _keys = [m for m in dict.fromkeys(re.findall(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+){1,}\b", _tx))
                     if len(m) >= 8]
            # The longest names are the most particular to this finding.
            _keys = sorted(_keys, key=lambda k: -len(k))[:4]
            # The name itself, then what it starts with: a_b_c_d -> a_b_c_, a_b_
            _want = {}
            for _k in _keys:
                _seg = _k.split("_")
                _want.setdefault(_k, _k)
                for _n in range(len(_seg) - 1, 1, -1):
                    _pre = "_".join(_seg[:_n]) + "_"
                    if len(_pre) >= 8:
                        _want.setdefault(_pre, _k)
            if not _want:
                return ""
            _lit = {w: re.compile(r"[\"'`]" + re.escape(w) + (r"[\"'`]" if w.endswith("_") else r"\b"))
                    for w in _want}
            _hits = []
            _own_file = str(f.get("file") or "").partition(":")[0].strip().strip("`")
            for _p, _b in _rs_all().items():
                if _p == _own_file:
                    continue  # the code under question is already shown
                _t = _zlib.decompress(_b).decode("utf-8", "replace")
                if not any(w in _t for w in _want):
                    continue
                _ls = _t.split("\n")
                for _i, _l in enumerate(_ls):
                    for _w, _rx in _lit.items():
                        if _w not in _l or not _rx.search(_l):
                            continue
                        _near = "\n".join(_ls[max(0, _i - 2):_i + 3])
                        if _CLEANS.search(_near):
                            # First the places most likely to be the one rule
                            # for all requests: in a file that also handles
                            # the value by its full name, and worded as
                            # removing what the client sent.
                            _rank = (0 if any(k in _t for k in _keys) else 1) + (
                                0 if re.search(r"(?i)untrusted|sanitiz|scrub|strip_|_strip\b|\.pop\(|\bdel\s",
                                               _near) else 1)
                            _hits.append((_w != _want[_w], _rank, -len(_w), _p, _i, _w))
                            break
            if not _hits:
                return ""
            _hits.sort()
            # Half for the name itself, half for what it starts with: a rule
            # written for a whole family of names is the likelier cleaner.
            _hits = ([h for h in _hits if not h[0]][:cap // 2] + [h for h in _hits if h[0]][:cap])
            _out, _used, _seen, _fns = [], 0, set(), []
            for _pre, _rk, _n, _p, _i, _w in _hits:
                if len(_out) >= cap or any((_p, j) in _seen for j in range(_i - 6, _i + 7)):
                    continue
                _seen.add((_p, _i))
                _ls = _rs_text(_p).split("\n")
                _own = next((x for x in sorted(_rs_rec(_p)["symbols"], key=lambda x: x["end"] - x["start"])
                             if x["kind"] != "class" and x["start"] <= _i + 1 <= x["end"]), None)
                _b = (f"`{_w}` at {_p}:{_i + 1}" + (f", in `{_own['qual']}`" if _own else "") + "\n```\n"
                      + "\n".join(f"{j + 1:>6} {_ls[j].rstrip()[:200]}"
                                  for j in range(max(0, _i - 6), min(len(_ls), _i + 7))) + "\n```")
                if _used + len(_b) > budget:
                    break
                _out.append(_b)
                _used += len(_b)
                if _own and (_p, _own["name"]) not in _fns:
                    _fns.append((_p, _own["name"]))
            # A helper that only answers "is this one of ours?" cleans nothing
            # by itself: show where it is used.
            for _p, _nm in _fns[:3]:
                _sy = next((x for x in _rs_rec(_p)["symbols"] if x["name"] == _nm), None)
                if not _sy or _sy["end"] - _sy["start"] > 12 or len(_nm) < 6:
                    continue
                _use = _rs_search([_nm + "("], budget=2500, per_term=3)
                if _use and _used + len(_use) <= budget + 2500:
                    _out.append(f"Where `{_nm}` is used:\n\n{_use}")
                    _used += len(_use)
            return "\n\n".join(_out)

        def _rs_whole_fn(path, line, max_chars=18000):
            """The function around a line, every line of it, numbered."""
            _sy = next((x for x in sorted(_rs_rec(path)["symbols"], key=lambda x: x["end"] - x["start"])
                        if x["kind"] != "class" and x["start"] <= line <= x["end"]), None)
            if not _sy:
                return ""
            _ls = _rs_text(path).split("\n")
            _t = "\n".join(f"{i:>5} {_ls[i - 1].rstrip()}" for i in range(_sy["start"], _sy["end"] + 1))
            if len(_t) > max_chars:
                # Keep the start and the part around the quoted line.
                _a = max(_sy["start"], line - 120)
                _t = ("\n".join(f"{i:>5} {_ls[i - 1].rstrip()}"
                                for i in range(_sy["start"], min(_sy["start"] + 40, _a)))
                      + "\n      [...]\n"
                      + "\n".join(f"{i:>5} {_ls[i - 1].rstrip()}"
                                  for i in range(_a, min(_sy["end"], line + 60) + 1)))[:max_chars]
            return (f"### `{_sy['qual']}` in `{path}`, lines {_sy['start']}-{_sy['end']}\n"
                    f"```\n{_t}\n```")

        # Controls set outside the application's code: by the web server in
        # front, the process manager, the container or the framework's own
        # settings. Each entry: words a finding on the subject uses, and how
        # such a control is written. The check used to search only for names
        # the model thought of; it confirmed "1 GB in one upload" for want of
        # the word LimitRequestBody (rai-governor, 2026-12-24).
        _SETTINGS = [
            ("the size of a request",
             r"\bsize\b|memory|upload|\bbody\b|payload|unbounded|exhaust|too large|\bCWE-(?:400|409|770)\b",
             r"LimitRequestBody|LimitXMLRequestBody|client_max_body_size|proxy-body-size|SecRequestBodyLimit|"
             r"max[_-]?request[_-]?(?:body|size)|max[_-]?(?:body|content)[_-]?(?:size|length)|"
             r"maxRequestBodySize|maxPostSize|maxSwallowSize|max-http-(?:post|form-post|request)|"
             r"max-file-size|bodyLimit|RequestBody\b.{0,20}max|limit_request_body|"
             r"DATA_UPLOAD_MAX|request body.{0,40}\d+\s*[KMG]i?B"),
            ("how often a caller can ask",
             r"rate.?limit|brute|throttl|flood|unlimited (?:requests|attempts)|too many|credential stuffing",
             r"limit_req|limit_conn|ratelimit|rate_limit|rate-limit|\bmod_evasive|DOSPageCount|fail2ban|"
             r"stick-table|throttl"),
            ("how long a request may take",
             r"time.?out|slowloris|slow (?:client|request)|hang(?:s|ing)?\b",
             r"RequestReadTimeout|proxy_read_timeout|client_(?:body|header)_timeout|ProxyTimeout|"
             r"\btimeout\s*[=:]\s*\S*\d|graceful_timeout"),
            ("HTTPS and what the application knows of it",
             r"\bTLS\b|\bHTTPS?\b.{0,60}(?:cookie|secure|scheme|plain|redirect|proxy)|\bSecure\b|"
             r"request\.url\.scheme|is_secure|unencrypted|cleartext|HSTS",
             r"forwarded[_-]allow[_-]ips|proxy[_-]headers|ProxyHeadersMiddleware|X-Forwarded-Proto|"
             r"SECURE_PROXY_SSL_HEADER|ForwardedHeaders|trust proxy|RemoteIpValve|SSLProtocol|"
             r"ssl_protocols|SSLEngine|Strict-Transport-Security|RewriteRule.{0,60}https"),
            ("headers sent with a response",
             r"header|CSP\b|Content-Security-Policy|clickjack|framing|sniff|referrer|"
             r"(?:local|session)Storage|browser storage|cached? by",
             r"Clear-Site-Data|Header\s+(?:always\s+)?(?:set|unset|merge)\s|add_header\s|"
             r"Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Referrer-Policy"),
            ("which other sites may call it",
             r"\bCORS\b|Access-Control|cross-origin|\bOrigin\b",
             r"Access-Control-Allow-Origin|CORSMiddleware|allow_origins|allowedOrigins|"
             r"CORS_(?:ALLOW|ORIGIN)"),
        ]
        _SETTINGS = [(n, re.compile(w, re.I if n != "HTTPS and what the application knows of it" else 0),
                      re.compile(h, re.I)) for n, w, h in _SETTINGS]
        _DOCISH = re.compile(r"\.(?:md|mdx|rst|adoc|txt)$", re.I)
        _TESTFILE = re.compile(r"(^|/)(tests?|testing|__tests__|spec|fixtures?)/|"
                               r"(^|/)(test_[^/]*|[^/]*_test)\.\w+$|\.(test|spec)\.\w+$", re.I)

        def _rs_docs():
            """Every other text file of the source and the supplemental data:
            the documents and set-up files the rest of the check leaves out."""
            if _rs.get("docs") is None:
                import zlib as _zlib
                _z = {}
                _ns = data_store.use_namespace(namespaces[0]) if namespaces else None
                try:
                    _all = list(_ns.list_keys() or []) if _ns else []
                except Exception:
                    _all = []
                _have = _rs_all()
                _ks = sorted(k for k in _all if k not in _have and not _TESTFILE.search(k)
                             and re.search(r"\.(?:md|mdx|rst|adoc|txt|conf|cfg|ini|toml|ya?ml|tpl|j2|erb|"
                                           r"epp|template|env|example|properties|xml|sh)$|"
                                           r"(?:^|/)(?:Dockerfile|Caddyfile|Procfile|\.htaccess)[^/]*$", k, re.I)
                             and not re.search(r"(^|/)(?:node_modules|vendor|dist|CHANGELOG[^/]*|"
                                               r"[^/]*lock[^/]*)(/|$)", k, re.I))
                for _i in range(0, len(_ks), 200):
                    try:
                        _tx = dict(_ns.get_many(_ks[_i:_i + 200]) or {})
                    except Exception:
                        _tx = {}
                    for _p, _t in _tx.items():
                        if isinstance(_t, str) and _t and len(_t) < 1_500_000:
                            _z[_p] = _zlib.compress(_t.encode("utf-8", "replace"), 1)
                _rs["docs"] = _z
            return _rs["docs"]

        def _rs_settings(f, budget=9000, per_topic=6):
            """Where the source, its set-up files and its documents set a
            limit or a header on the subject of this finding."""
            import zlib as _zlib
            _tx = " ".join(str(f.get(k) or "") for k in
                           ("title", "observed", "inferred", "data_flow", "impact", "remediation", "cwe"))
            _topics = [(n, h) for n, w, h in _SETTINGS if w.search(_tx)]
            if not _topics:
                return ""
            _own = str(f.get("file") or "").partition(":")[0].strip().strip("`")
            _hits = {n: [] for n, _ in _topics}
            for _set in (_rs_all(), _rs_docs()):
                for _p, _b in _set.items():
                    _t = _zlib.decompress(_b).decode("utf-8", "replace")
                    for _n, _h in _topics:
                        if not _h.search(_t):
                            continue
                        _ls = _t.split("\n")
                        _k = 0
                        for _i, _l in enumerate(_ls):
                            if len(_l) > 2000 or not _h.search(_l):
                                continue
                            _cm = bool(re.match(r"\s*(#(?!\[)|//|\*|<!--)", _l)) and not _DOCISH.search(_p)
                            _code = bool(re.search(r"\.(?:py|js|jsx|ts|tsx|java|go|rs|rb|php|cs|kt|scala|c|cc|cpp)$", _p))
                            # Set-up files, then code, then documents; a
                            # comment on its own sets nothing.
                            _hits[_n].append((2 if _DOCISH.search(_p) else 1 if _code else 0,
                                              _cm, _k, _p != _own, _p, _i, _ls))
                            _k += 1
                            if _k >= 4:
                                break
            _out, _used, _seen = [], 0, set()
            for _n, _ in _topics:
                _h = sorted(_hits[_n], key=lambda x: x[:6])
                if not _h:
                    _b = f"## {_n}\n\nNothing found."
                    _out.append(_b)
                    _used += len(_b)
                    continue
                # A document can name a limit set on a server whose
                # configuration is not in the repository: keep room for two.
                _d = [x for x in _h if x[0] == 2]
                _pick = [x for x in _h if x[0] != 2][:per_topic - min(2, len(_d))]
                _pick += _d[:per_topic - len(_pick)]
                _lines = [f"## {_n}"]
                for _kd, _cm, _k, _o, _p, _i, _ls in _pick:
                    if any((_p, j) in _seen for j in range(_i - 2, _i + 3)):
                        continue
                    _w = (f"{_p}:{_i + 1}" + (" (a document)" if _kd == 2 else "") + "\n"
                          + "\n".join(f"{j + 1:>6} {_ls[j].rstrip()[:240]}"
                                      for j in range(max(0, _i - 2), min(len(_ls), _i + 3))))
                    if _used + len(_w) > budget:
                        break
                    _seen.add((_p, _i))
                    _lines.append(_w)
                    _used += len(_w)
                if len(_lines) > 1:
                    _out.append("\n\n".join(_lines))
            if not any(_hits.values()):
                return ""
            return "\n\n".join(_out)

        def _claim_names(f):
            """Code names a finding's own text mentions: declarations worth
            showing, and strings worth searching for (HTTP header names)."""
            _tx = " ".join(str(f.get(k) or "") for k in
                           ("observed", "inferred", "data_flow", "remediation", "title"))
            _decl = [m for m in dict.fromkeys(re.findall(r"\b_?[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+\b|"
                                                         r"\b[a-z]+(?:[A-Z][a-z0-9]+)+\b", _tx))
                     if len(m) >= 6]
            _hdr = list(dict.fromkeys(re.findall(r"\b[A-Z][a-z]+(?:-[A-Z][a-z]+)+\b", _tx)))
            # A setting named in capitals: what matters is where it is read. A
            # default password was reported from the settings file; the panel
            # refuses that value, in another file (rai-governor c706a6b).
            _caps = [m for m in dict.fromkeys(re.findall(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b", _tx))
                     if len(m) >= 8]
            return _decl[:12], _hdr[:5] + _caps[:4]

        def _rs_window(path, line, around=40, max_chars=6000):
            _ls = _rs_text(path).split("\n")
            _a, _b = max(1, line - around), min(len(_ls), line + around)
            _t = "\n".join(f"{i:>5} {_ls[i - 1].rstrip()}" for i in range(_a, _b + 1))
            return f"### `{path}` lines {_a}-{_b}\n```\n{_t[:max_chars]}\n```"

        def _path_literals(route, files, cap=12):
            """Where a route's path is written as a string in the given files,
            with the name of the list or function it is in."""
            _want = str(route or "").rstrip("/")
            if len(_want) < 4:
                return [], 0
            _segs = [_want]
            _cut = _want.split("/{")[0].split("/:")[0].rstrip("/")
            if len(_cut) >= 4 and _cut != _want:
                _segs.append(_cut)
            _out, _n = [], 0
            for _p in files:
                _t = _rs_text(_p)
                if not _t:
                    continue
                _n += 1
                if not any(s in _t for s in _segs):
                    continue
                _ls = _t.split("\n")
                for _i, _l in enumerate(_ls):
                    if not any(re.search(r"[\"'`]" + re.escape(s) + r"(?:/?\*|/)?[\"'`]", _l) for s in _segs):
                        continue
                    _ind, _own = len(_l) - len(_l.lstrip()), ""
                    for _j in range(_i - 1, max(-1, _i - 800), -1):
                        _x = _ls[_j]
                        if _x.strip() and len(_x) - len(_x.lstrip()) < _ind and re.search(r"[=:(]\s*[\[({]?\s*$", _x):
                            _own = _x.strip()
                            break
                    _out.append(f"{_p}:{_i + 1}: {_cm_clip(_l, 100)}"
                                + (f"   (inside `{_cm_clip(_own, 80)}`)" if _own else ""))
                    if len(_out) >= cap:
                        return _out, _n
            return _out, _n

        def _finding_symbol(f):
            """(file, declaration) a finding is about; either may be None."""
            _p = str(f.get("file") or "").partition(":")[0].strip().strip("`")
            if _p not in _rs_keys():
                return None, None
            _syms = [s for s in _rs_rec(_p)["symbols"] if s["kind"] != "class"]
            _byname = []
            for _n in re.findall(r"[A-Za-z_][\w.]*", str(f.get("function") or "")):
                _byname += [s for s in _syms if s["qual"] == _n or s["name"] == _n.split(".")[-1]]
            try:
                _ln = int(re.search(r"\d+", str(f.get("line") or "0")).group(0))
            except Exception:
                _ln = 0
            _inside = [s for s in _byname if s["start"] <= _ln <= s["end"]]
            if _inside or _byname:
                return _p, (_inside or _byname)[0]
            _at = [s for s in _syms if _ln and s["start"] <= _ln <= s["end"]]
            return _p, (min(_at, key=lambda s: s["end"] - s["start"]) if _at else None)

        def _evidence(f, budget):
            """The source that settles whether a control is missing: the code
            named, how it is reached, what guards it, what it calls and who
            calls it."""
            _p, _s = _finding_symbol(f)
            _out, _used, _have = [], 0, set()

            def _add(title, body, limit=None):
                nonlocal _used
                _b = body if limit is None else body[:limit]
                if _b and _used + len(_b) <= budget:
                    _out.append(f"## {title}\n\n{_b}")
                    _used += len(_b) + len(title) + 6
                    return True
                return False
            if not _p:
                return "", set()
            _names = [x[1].split(".")[-1] for x in _central["fns"]]
            _shown_central = set(_central["fns"]) if _central["text"] else set()

            def _named():
                """What the finding's own text names, wherever it is."""
                for _nm in _claim_names(f)[0]:
                    _t = _rs_find(_p, (_nm,))
                    if not _t:
                        _d = [d for d in _rs_name_index().get(_nm, [])]
                        if len(_d) == 1:
                            _sy = next((x for x in _rs_rec(_d[0][0])["symbols"] if x["name"] == _nm), None)
                            _t = (_d[0][0], _sy["qual"]) if _sy else None
                    if _t and _t not in _have and _t not in _shown_central:
                        _sy = _rs_sym(*_t)
                        if _sy and _sy["kind"] != "class":
                            _have.add(_t)
                            _add(f"Named in the finding: {_t[1]}", _rs_source(_t[0], _t[1], 2500, _names))
            if not _s:
                try:
                    _ln = int(re.search(r"\d+", str(f.get("line") or "1")).group(0))
                except Exception:
                    _ln = 1
                _add("The code the finding is about", _rs_window(_p, _ln, 60))
                _named()
                return "\n\n".join(_out), {_p}
            _key = (_p, _s["qual"])
            _have.add(_key)
            _src = _rs_source(_p, _s["qual"], 14000, _names)
            _ln = re.search(r"\d+", str(f.get("line") or ""))
            if "not shown" in _src and _ln:
                _src += "\n\n" + _rs_window(_p, int(_ln.group(0)), 30, 5000)
            _add("The code the finding is about", _src)
            _rec = _rs_rec(_p)
            _routes = [r for r in _rec["routes"] if r.get("handler") == _s["qual"]]
            _gates = []
            if _routes:
                _lines = []
                for _r in _routes:
                    _lines.append(f"{_r['method']} {_r['path']} at {_p}:{_r['line']}: dependencies "
                                  f"found: {', '.join(_r['deps']) or 'none by this program (it can miss them)'}"
                                  + (f"; called in the body: {', '.join(_r['body_deps'])}"
                                     if _r.get("body_deps") else ""))
                    for _d in list(_r["deps"]) + list(_r.get("body_deps") or []):
                        _t = _rs_find(_p, tuple(str(_d).split("(", 1)[0].strip().split(".")))
                        if _t and _t not in _gates:
                            _gates.append(_t)
                # Set-up of this file's own router, here or under the name it
                # is imported by, and any middleware.
                _wires = []
                for _q, _rr in _code_map()["files"].items():
                    if _TESTISH.search(_q) or not _rr["wiring"]:
                        continue
                    _mine = {r["router"] for r in _routes} if _q == _p else {
                        k for k, v in _rr["imports"].items()
                        if (v[1] is None and _rs_module(v[0]) == _p)
                        or (v[1] and (_rs_module(v[0]) == _p or _rs_module(v[0] + "." + v[1]) == _p))}
                    for _w in _rr["wiring"]:
                        if "add_middleware" in _w or ("include_router" in _w and any(
                                m and re.search(r"include_router\(" + re.escape(m) + r"\b", _w) for m in _mine)):
                            _wires.append(f"{_q}: {_w}")
                _wires = _wires[:12]
                if _wires:
                    _lines.append("Router and middleware set-up seen in this bundle's files:")
                    _lines += ["  " + _cm_clip(w, 220) for w in _wires]
                # Where the path itself is listed: gates that decide by path
                # do it from lists far from both the gate and the handler.
                _gf = []
                for _t in _gates + _central["fns"]:
                    for _q in [_t[0]] + [m for m in (
                            [_rs_module(x) for x in (_rs_rec(_t[0]).get("stars") or [])]
                            + [_rs_module(v[0]) for v in _rs_rec(_t[0])["imports"].values()]) if m]:
                        if _q not in _gf:
                            _gf.append(_q)
                for _r in _routes[:3]:
                    _hits, _nf = _path_literals(_r["path"], _gf[:60])
                    if _hits:
                        _lines.append(f"The path {_r['path']} is listed at:")
                        _lines += ["  " + h for h in _hits]
                    elif _nf:
                        _lines.append(f"The path {_r['path']} is written in none of the {_nf} file(s) "
                                      "the central controls are in or import from. If a central "
                                      "control allows some callers only listed paths, they are "
                                      "refused this one.")
                _add("How it is reached", "\n".join(_lines), 6000)
            for _t in _gates[:4]:
                if _t not in _shown_central and _t not in _have:
                    _have.add(_t)
                    _add(f"A dependency of this route: {_t[1]}", _rs_source(_t[0], _t[1], 5000, _names))
            _callees = [c for c in _rs_calls(_p, _s["qual"]) if c not in _have and c not in _shown_central]
            _callees.sort(key=lambda c: not _SEC_NAME.search(c[1].split(".")[-1]))
            for _c in _callees[:14]:
                _sy = _rs_sym(*_c)
                if not _sy or _sy["kind"] == "class":
                    continue
                _have.add(_c)
                _add(f"Called by it: {_c[1]}", _rs_source(_c[0], _c[1], 3200, _names))
            _callers = list(_code_map()["callers"].get(_key, []))
            for _sy in _rec["symbols"]:
                if _sy["qual"] != _s["qual"] and any(c[-1] == _s["name"] and (len(c) == 1 or c[0] in ("self", "cls"))
                                                     for c in _sy["calls"]):
                    _callers.append((_p, _sy["qual"]))
            _callers = [c for c in _callers if not _TESTISH.search(c[0])]
            _named()
            _n_call = 0
            for _c in _callers:
                _sy = _rs_sym(*_c)
                if not _sy or _c in _have:
                    continue
                _have.add(_c)
                _ls = _rs_text(_c[0]).split("\n")
                _at = next((i for i in range(_sy["start"], min(_sy["end"], len(_ls)) + 1)
                            if re.search(r"\b" + re.escape(_s["name"]) + r"\s*\(", _ls[i - 1])
                            and i != _sy["start"]), _sy["start"])
                if _add(f"A caller of it: {_c[1]}", _rs_window(_c[0], _at, 25, 3000)):
                    _n_call += 1
                if _n_call >= 3:
                    break
            return "\n\n".join(_out), _have

        def _lookup(names, near, have, budget):
            """Source for what a check asked to see, by name or file:name."""
            _out, _used, _found, _lost = [], 0, 0, []
            for _n in names[:6]:
                _raw = str(_n or "").strip().strip("`").replace("()", "")
                if not _raw:
                    continue
                _f, _sep, _nm = _raw.rpartition(":")
                _nm = _nm.strip()
                _hits = []
                if not re.match(r"^[A-Za-z_][\w.]*$", _nm) or "/" in _raw and not _sep:
                    _pth = [k for k in _rs_keys() if k == _raw or k.endswith("/" + _raw.lstrip("./"))]
                    if len(_pth) == 1:
                        _t = _cm_card(_code_map(), _pth[0], "full", max_syms=80) \
                            if _pth[0] in _code_map()["files"] else _rs_text(_pth[0])[:4000]
                        _out.append(f"### `{_pth[0]}`\n{_t[:4000]}")
                        _found += 1
                    else:
                        _lost.append(_raw)
                    continue
                _ch = tuple(_nm.split("."))
                _t = _rs_find(near, _ch) if near else None
                if not _t:
                    for _c in list(have) + _central["fns"]:
                        if isinstance(_c, tuple):
                            _t = _t or _rs_find(_c[0], _ch)
                if _t:
                    _hits = [_t]
                _txts = []
                for _h in _hits:
                    if _h not in have:
                        _txts.append(_rs_source(_h[0], _h[1], 6000, [x[1].split(".")[-1] for x in _central["fns"]]))
                        have.add(_h)
                if not _hits:
                    _cand = _rs_name_index().get(_ch[-1]) or _rs_name_index().get(_ch[0]) or []
                    if _f:
                        _cand = [c for c in _cand if _f.strip("./") in c[0]] or _cand
                    for _pq, _ln in _cand[:3]:
                        _sy = next((s for s in _rs_rec(_pq)["symbols"] if s["start"] <= _ln <= s["end"]
                                    and s["name"] == _ch[-1]), None)
                        _txts.append(_rs_source(_pq, _sy["qual"], 5000) if _sy and _sy["kind"] != "class"
                                     else _rs_window(_pq, _ln + 35, 38, 5000))
                _txts = [t for t in _txts if t]
                if not _txts:
                    _lost.append(_raw)
                    continue
                _found += 1
                for _t in _txts:
                    if _used + len(_t) <= budget:
                        _out.append(_t)
                        _used += len(_t)
            if _lost:
                _out.append("Not found by name in the source (this does not mean it does not exist): "
                            + ", ".join(_lost))
            return "\n\n".join(_out), _found

        def _quote_ok(control):
            """The file and line of a quoted control, when the quote is really
            there and is code that does something."""
            if not isinstance(control, dict):
                return None
            _n = str(control.get("file") or "").strip().strip("`").partition(":")[0].lstrip("./")
            _p = _n if _n in _rs_keys() else None
            if not _p and _n:
                _h = [k for k in _rs_keys() if k.endswith("/" + _n)]
                _p = _h[0] if len(_h) == 1 else None
            if not _p:
                return None
            _q = [re.sub(r"^\s*\d+\s+", "", l) for l in str(control.get("quote") or "").split("\n")]
            _q = [" ".join(l.split()) for l in _q if l.strip() and l.strip() != "..."]
            _q = [l for l in _q if len(l) >= 8 and not re.match(
                r"^(#|//|\*|\"\"\"|'''|import |from |(?:async )?def |class |function |fn |func )", l)]
            if not _q:
                return None
            _ls = [" ".join(l.split()) for l in _rs_text(_p).split("\n")]
            _first = None
            for _l in _q[:12]:
                _hit = [i for i, x in enumerate(_ls, 1) if _l in x]
                if not _hit:
                    return None
                if _first is None:
                    try:
                        _near = int(re.search(r"\d+", str(control.get("line") or "0")).group(0))
                    except Exception:
                        _near = 0
                    _first = min(_hit, key=lambda i: abs(i - _near)) if _near else _hit[0]
            return _p, _first

        _VER_RULES = """You are checking one finding from a security audit against the source code.
Most findings say that something is missing (a check, a validation, a limit, a
protection), or that code does something unsafe. The auditor may have seen that code
only in outline: a signature or a docstring, not the body. The auditor saw only some of the files, so the control may
exist where they did not look, and the code may not do what they took it to do. You
are shown the code the finding is about, how it is reached,
what guards it, what it calls and what calls it.

Decide one of:
- "confirm": you followed the path a request takes to this code, and nothing on it
  provides the control. Name in "search" up to six short strings that code providing
  the control anywhere in this repository would contain: a header name, a setting, an
  API call, a function name. They are searched for before the finding is kept.
- "withdraw": a control on that path does what the finding says is missing, for the
  attacker the finding describes. Quote the lines that do it, copied exactly from the
  source shown. A control that covers only part of the claim is not enough: if a real
  weakness remains, confirm. Also withdraw when the code itself contradicts what the
  finding says it does; quote the lines that contradict it as the control.
- "need": the answer depends on code you were not shown. Name it.
- "unsure": you cannot tell, and no named piece of code would settle it.

Rules:
- Do not withdraw because the issue is unlikely, minor, documented, or probably
  handled elsewhere. Withdraw only for a control you can quote.
- A comment, a docstring or a function's name is not a control. Read what it does.
- A default matters: a control that is off unless configured does not settle a finding
  about the default.
- If a central control refuses this caller before the handler runs, the handler does
  not need its own check.
- A finding that a caller of some role can do something through a route holds only if
  that role reaches the route. Before confirming one, take the route's full path and the
  attacker's role through the control that decides by route, branch by branch in order,
  and name in "why" the branch that lets them in. If no branch does by default, the
  finding is withdrawn: quote the lines that refuse. A check that is skipped for this
  caller does not matter when an earlier control has already refused them.

Answer with one JSON object and nothing else:
{"decision": "confirm" | "withdraw" | "need" | "unsure",
 "why": "<one or two sentences: the path you followed and what you found on it>",
 "control": {"file": "<path>", "line": <number>, "quote": "<the lines, exactly>"} or null,
 "need": ["<function or file:function>", ...],
 "search": ["<string>", ...]}
"""
        _VER_SECOND = """

## Second look

A first check concluded this finding should be withdrawn, because of this control:

%s

Reason given: %s

Try to prove that wrong. Take the attacker the finding describes and trace their
request. Does this control run on that path, before the code in question, by default?
Does it refuse THIS caller for THIS route or input, or only others?

A control that decides by route or by role has several branches, and the one that
refuses is often the last. Read the whole function, shown below in full where it could
be found. Go through its branches in order with this route's full path (router prefix
included) and this caller's role. A branch that lets through every path starting with
some prefix, a wildcard, a list the path is in, or a role the caller has, comes first:
if any such branch matches, the refusal further down never runs for this request, and
the control does not settle the finding. In "why", name the branch this request takes.

If the attack still works in any default configuration, answer "confirm" and say how.
If it is refused, answer "withdraw" and quote the control again."""

        async def _verify_ask(user):
            _ver["calls"] += 1
            _r, _ = await call_llm(
                provider=_ver_tier["provider"], model=_ver_tier["model"],
                messages=[{"role": "user", "content": user}],
                parameters=_ver_tier["params"], timeout=_ver_tier["timeout"],
                cache_prefix=_VER_RULES + (_central["text"] or ""), **_stream_kw(_ver_tier))
            _t = re.sub(r"^```(?:json)?\s*|\s*```\s*$", "", (_r or "").strip())
            _dec = json.JSONDecoder(strict=False)
            for _m in re.finditer(r"\{", _t):
                try:
                    _o, _ = _dec.raw_decode(_t[_m.start():])
                except Exception:
                    continue
                if isinstance(_o, dict) and _o.get("decision"):
                    return _o
            return {}

        async def _verify_one(f, sid):
            """{"result": confirmed|withdrawn|unsure|failed, "why", "file", "line"}"""
            _claim = "\n".join(f"{k}: {str(f.get(k)).strip()[:2500]}" for k in
                               ("title", "severity", "file", "line", "function", "code", "observed",
                                "inferred", "data_flow", "attacker", "impact") if f.get(k) not in (None, ""))
            _room = int(os.environ.get("ASVS_VERIFY_EVIDENCE_CHARS") or 48000)
            _ev, _have = _evidence(f, _room)
            if not _ev:
                return {"result": "unsure", "why": "the code it names could not be located in the source"}
            _near = str(f.get("file") or "").partition(":")[0].strip().strip("`")
            _base = (f"# The finding (ASVS {sid}: {_req_names.get(sid, '')})\n\n{_claim}\n\n"
                     f"# The source\n\n{_ev}")
            _extra = ""
            _ans = {}
            for _round in range(3):
                _ans = await _verify_ask(_base + _extra + (
                    "\n\nThis is the last round: do not answer \"need\"." if _round == 2 else ""))
                if str(_ans.get("decision")).lower() != "need":
                    break
                _nm = _ans.get("need") if isinstance(_ans.get("need"), list) else [_ans.get("need")]
                _more, _got = _lookup([x for x in _nm if x], _near, _have, 24000)
                _extra += "\n\n# What you asked to see\n\n" + (_more or "Nothing was named.")
                await asyncio.sleep(0)
            _d = str(_ans.get("decision") or "").lower()
            # "It is not here" is only known by looking. A confirmation rests
            # on the code that was shown; the control can be somewhere no call
            # leads to (rai-governor clears the browser's storage with a header
            # on the server's logout response, and two findings against the web
            # client were confirmed without it).
            if _d in ("confirm", "unsure"):
                _st = _ans.get("search") if isinstance(_ans.get("search"), list) else []
                try:
                    _found = await asyncio.to_thread(_rs_search, _claim_names(f)[1] + list(_st))
                except Exception as _se:
                    _found = ""
                    print(f"[bundle {bundle_label}] WARN: source search failed "
                          f"({type(_se).__name__}: {str(_se)[:120]})", flush=True)
                try:
                    _clean = await asyncio.to_thread(_rs_cleaners, f)
                except Exception as _se:
                    _clean = ""
                    print(f"[bundle {bundle_label}] WARN: search for input cleaning failed "
                          f"({type(_se).__name__}: {str(_se)[:120]})", flush=True)
                if _clean:
                    _ver["cleaners"] = _ver.get("cleaners", 0) + 1
                    _clean = ("\n\n# Where the source removes or overwrites these request values\n\n"
                              "The finding says a value comes from the client. A program looked through "
                              "every file for places that remove, reject or overwrite a value of that "
                              "name, or every value whose name starts the same way:\n\n" + _clean
                              + "\n\nWork out whether one of these runs on the request before the code "
                              "the finding is about, for the field the finding names (a body field, a "
                              "header and a metadata key are different things). If it does, the client "
                              "cannot supply the value and the finding is withdrawn: quote those lines. "
                              "If you cannot tell whether it runs first, answer \"unsure\".")
                # The route gate, whole. Central controls show long functions
                # cut down to where they refuse, which hides the branches that
                # let a caller in; a finding was confirmed on a 17k-file gateway for a
                # role the gate never lets reach the route.
                _gate = ""
                try:
                    _fp, _fs = _finding_symbol(f)
                    _is_route = bool(_fp and _fs and any(
                        r.get("handler") == _fs["qual"] for r in _rs_rec(_fp)["routes"]))
                    if _is_route or re.search(r"(?<![\w.])/[a-z][\w{}-]*(?:/[\w{}:.-]+)*", _claim):
                        _g = [t for t in _central["fns"]
                              if re.search(r"route|path|endpoint", t[1].split(".")[-1], re.I)][:2]
                        _gate = "\n\n".join(x for x in (
                            _rs_whole_fn(t[0], _rs_sym(*t)["start"], 12000) for t in _g) if x)
                except Exception as _se:
                    print(f"[bundle {bundle_label}] WARN: route gate not shown "
                          f"({type(_se).__name__}: {str(_se)[:120]})", flush=True)
                if _gate:
                    _ver["gates"] = _ver.get("gates", 0) + 1
                    _gate = ("\n\n# The control that decides by route, nothing left out\n\n"
                             "The finding is about a route. Before confirming, take the route's full "
                             "path (router prefix included) and the attacker's role through these "
                             "branches in order, and name in \"why\" the branch that lets this "
                             "caller in. If none does by default, withdraw and quote the lines that "
                             "refuse.\n\n" + _gate)
                _sets = ""
                try:
                    _sets = await asyncio.to_thread(_rs_settings, f)
                except Exception as _se:
                    print(f"[bundle {bundle_label}] WARN: search for settings failed "
                          f"({type(_se).__name__}: {str(_se)[:120]})", flush=True)
                if _sets:
                    _ver["settings"] = _ver.get("settings", 0) + 1
                    _sets = ("\n\n# Limits and settings outside the code in question\n\n"
                             "A program looked in the code, the set-up files and the documents for "
                             "places that set these. Many will have nothing to do with this finding.\n"
                             "- A set-up file or code that applies to this request by default is a "
                             "control: withdraw and quote it if it settles the finding.\n"
                             "- If it only makes the problem smaller (a cap on the whole request, "
                             "say), work out what is still possible under it. If that is no longer a "
                             "weakness, withdraw; if it is, confirm and state the real figure in "
                             "\"why\".\n"
                             "- A document that says a server in front applies a limit is not proof "
                             "that it does. If the finding depends on that limit being absent, answer "
                             "\"unsure\" and name the document and the limit in \"why\".\n\n" + _sets)
                if _found or _clean or _gate or _sets:
                    _ver["searched"] += 1
                    _extra += (("\n\n# Searched for in the whole source\n\nYou were about to answer "
                                f"\"{_d}\". These strings were looked for in every file, tests left out:\n\n"
                                + _found + "\n\nDecide again with this. If one of these places does what the "
                                "finding says is missing, for the attacker it describes, withdraw and quote "
                                "it. If not, confirm.") if _found else
                               f"\n\nYou were about to answer \"{_d}\". Decide again with what follows.")
                    _extra += _clean + _gate + _sets
                    _a2 = await _verify_ask(_base + _extra)
                    if str(_a2.get("decision") or "").lower() in ("confirm", "withdraw", "unsure"):
                        _ans, _d = _a2, str(_a2["decision"]).lower()
            _why = _cm_clip(_ans.get("why") or "", 400)
            if _d == "confirm":
                return {"result": "confirmed", "why": _why}
            if _d != "withdraw":
                return {"result": "unsure", "why": _why or "the check gave no usable answer"}
            _at = _quote_ok(_ans.get("control"))
            if not _at:
                return {"result": "unsure", "why": "a control was named, but the lines quoted for it "
                                                   "are not in the source"}
            if _DOCISH.search(_at[0]) and "# Limits and settings outside the code" in _extra:
                return {"result": "unsure", "why": f"{_at[0]}:{_at[1]} documents a control that is "
                        "not in the source; whether it is in place has to be checked there. " + _why}
            _ctl = (f"{_at[0]}:{_at[1]}\n```\n" + str(_ans["control"].get("quote"))[:1500] + "\n```")
            try:
                _whole = _rs_whole_fn(_at[0], _at[1])
            except Exception:
                _whole = ""
            _again = await _verify_ask(_base + _extra + _VER_SECOND % (_ctl, _why or "none") + (
                "\n\n## The control's whole function, nothing left out\n\n" + _whole if _whole else ""))
            if str(_again.get("decision") or "").lower() != "withdraw":
                return {"result": "unsure", "why": f"a possible control at {_at[0]}:{_at[1]}, but a "
                        "second look did not agree that it settles this: "
                        + _cm_clip(_again.get("why") or "no reason given", 300)}
            return {"result": "withdrawn", "why": _why, "file": _at[0], "line": _at[1]}

        async def _verify_sections(secs, label):
            """Check each finding of ASVS_VERIFY_MIN_SEVERITY or above. Picking
            the ones that claim an absence by their wording let one through
            ("there is no code in the logout path"), and one written from an
            outline can be wrong whatever it claims. A finding
            is dropped only for a control quoted from the source and agreed on
            twice; it is then listed among the section's positive patterns, so
            the report shows what was withdrawn and why. Any failure keeps the
            finding."""
            for s in secs:
                _keep, _gone = [], []
                for f in (s.get("findings") or []):
                    if (not isinstance(f, dict) or not f.get("title")
                            or _VER_RANK.get(str(f.get("severity") or "low").lower(), 3) > _ver_min):
                        _keep.append(f)
                        continue
                    _mk = (s["id"], str(f.get("file")), str(f.get("function")),
                           " ".join(re.findall(r"\w+", str(f.get("title")).lower())))
                    _r = _ver["memo"].get(_mk)
                    if _r is None:
                        try:
                            _r = await _verify_one(f, s["id"])
                        except Exception as _e:
                            _r = {"result": "failed", "why": f"{type(_e).__name__}: {str(_e)[:160]}"}
                        if _r["result"] != "failed":
                            _ver["memo"][_mk] = _r
                        _ver["checked"] += 1
                        _ver[_r["result"]] += 1
                        print(f"[bundle {bundle_label}] source check, batch {label}, {s['id']} "
                              f"\"{_cm_clip(f.get('title'), 90)}\": {_r['result']}"
                              + (f" ({_r['file']}:{_r['line']})" if _r.get("file") else "")
                              + f" -- {_cm_clip(_r['why'], 200)}", flush=True)
                    if _r["result"] == "withdrawn":
                        _gone.append((f, _r))
                        continue
                    f["source_check"] = {
                        "confirmed": "confirmed. ", "unsure": "not settled. ",
                        "failed": "not done. "}[_r["result"]] + _r["why"]
                    _keep.append(f)
                if not _gone:
                    continue
                s["findings"] = _keep
                s["positive"] = [{
                    "name": _WITHDRAWN,
                    "what": f"\"{_cm_clip(f.get('title'), 160)}\" (was "
                            f"{str(f.get('severity') or 'low').lower()}, "
                            f"{str(f.get('file') or 'no file').partition(':')[0]}). {r['why']}",
                    "file": r["file"], "line": r["line"]} for f, r in _gone] + list(s.get("positive") or [])
                if not _keep and str(s.get("verdict") or "").lower() in ("fail", "partial"):
                    s["verdict"] = "pass"
                    s["reason"] = ("the only issue reported here was withdrawn after a source check: "
                                   + _gone[0][1]["why"])
            return secs

        # =============================================================
        # Step 3: Code inventory (Sonnet, file-set-hash cached) [T5]
        # =============================================================
        cached_inventory = None if _static_inv else inventory_cache_ns.get(inventory_cache_key)
        if _static_inv:
            # Rendered further down, once the prompt budget is known, and
            # again after file selection so it describes the files this
            # bundle actually reads.
            code_inventory = ""
            print(f"[bundle {bundle_label}] inventory: code map built in code for "
                  f"{_n_primary} file(s), no model calls "
                  f"(ASVS_AUDIT_INVENTORY_MODE={_inv_mode}, over {_inv_auto_files} files)",
                  flush=True)
        elif cached_inventory:
            code_inventory = cached_inventory
        else:
            for _ln in _inv_log:
                print(_ln, flush=True)
            inventory_prompt_template = """You are a security code analyst. Extract a structured code inventory from each file below.

For each file, produce:
1. **Imports** — list all imports (especially security-related: auth, crypto, validators, sanitizers, path handling)
2. **Classes** — name, base classes, key methods with signatures
3. **Functions** — name, parameters (with types if available), decorators, line numbers (approximate)
4. **Security-relevant patterns** — validators, auth checks, path operations, file operations, crypto operations
5. **Routes/endpoints** — any URL routing, decorators like @app.route, @router.get, etc.
6. **Configuration** — security-relevant config values, environment variables

Return the inventory as compact markdown: one short block per file, at most
about 15 lines each. List only what a security reviewer needs (security-related
imports, entry points, auth/crypto/path/file/subprocess/network operations,
config and env vars); leave out ordinary imports, getters and helpers. Never
repeat a file or a line.

FILES:
"""

            # With a platform budget the window is no longer the limit -- the
            # answer is (see below); without one keep 40% of the window.
            _inv_platform_budget = input_budget(INV, int((INVENTORY_PARAMS or {}).get("max_tokens") or 0) or None)
            SAFE_SONNET_LIMIT_INV = (int(_inv_platform_budget * 0.80) if _inv_platform_budget
                                     else int(INVENTORY_CONTEXT * 0.40))
            inv_template_tokens = est_tokens(inventory_prompt_template, INV["provider"], INV["model"])
            inv_budget = SAFE_SONNET_LIMIT_INV - inv_template_tokens
            # SIZE BY THE ANSWER, NOT ONLY THE WINDOW. An inventory of N
            # tokens of code runs to a large fraction of N, and a batch sized
            # at 40% of qwen3-8b's 30k window (12k of code) answered past its
            # 8,192-token ceiling again and again ("answer cut off ... 34,204
            # chars"), dropping the inventory of the batch's last files. Code
            # per batch is held to ASVS_AUDIT_INVENTORY_INPUT_PER_OUTPUT
            # (default 0.6) times the output ceiling, less what thinking uses.
            # 1.0 was still too much for qwen3-8b with thinking off: 2026-12-08,
            # batches of ~7.4k tokens of code answered 27,815 chars and were
            # cut off at 8,192 tokens. Answers that still hit the ceiling are
            # split and redone below.
            try:
                _inv_ratio = float(os.environ.get("ASVS_AUDIT_INVENTORY_INPUT_PER_OUTPUT") or 0.6)
            except ValueError:
                _inv_ratio = 0.6
            _inv_out = int((INVENTORY_PARAMS or {}).get("max_tokens") or 0)
            if _inv_out > 0 and _inv_ratio > 0:
                _thinks = str((INVENTORY_PARAMS or {}).get("reasoning_effort") or "").lower() \
                    not in ("", "none", "disable", "disabled")
                _by_answer = int(_inv_out * (0.75 if _thinks else 0.9) * _inv_ratio)
                if _by_answer < inv_budget:
                    inv_budget = max(2000, _by_answer)

            inv_batches = []
            current_batch = {}
            current_tokens = 0
            for path in sorted_relevant:
                content = relevant_files[path]
                entry = f"\n--- {path} ---\n{content}\n"
                entry_tokens = est_tokens(entry, INV["provider"], INV["model"])
                if entry_tokens > inv_budget:
                    # A single file larger than the batch budget. Isolating
                    # it into its own batch is not enough if it exceeds the
                    # window on its own — truncate the content to fit.
                    # Inventory only needs structure, so a head slice is
                    # acceptable degradation vs dropping the file.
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

            async def inventory_batch(i, batch, depth=0):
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
                                _inv_partial[i] = True
                                print(f"[bundle {bundle_label}] inventory sub-batch failed: {e}", flush=True)
                        return "\n\n".join(results)

                    # Retries handled centrally in call_llm. On failure
                    # the inventory entry for this batch is dropped; the
                    # caller filters empty results before joining.
                    try:
                        resp, _ = await call_llm(
                            provider=INV["provider"], model=INV["model"],
                            messages=messages, parameters=INVENTORY_PARAMS,
                            timeout=INVENTORY_TIMEOUT,
                            cache_prefix=inventory_prompt_template, **_stream_kw(INV))
                    except Exception as e:
                        print(f"[bundle {bundle_label}] inventory batch {i+1} FAILED: {e}", flush=True)
                        return ""
                # AN ANSWER AT THE CEILING WAS CUT OFF: the batch's last files
                # have no inventory. Redo it in halves (outside the semaphore,
                # each half takes its own slot), down to single files.
                if (_inv_out and len(batch) > 1 and depth < 3
                        and est_tokens(resp or "", INV["provider"], INV["model"]) >= int(_inv_out * 0.9)):
                    items = list(batch.items())
                    mid = len(items) // 2
                    print(f"[bundle {bundle_label}] inventory batch {i+1}: answer reached the "
                          f"{_inv_out:,}-token limit; redoing its {len(items)} file(s) in halves",
                          flush=True)
                    halves = await asyncio.gather(
                        inventory_batch(i, dict(items[:mid]), depth + 1),
                        inventory_batch(i, dict(items[mid:]), depth + 1))
                    if all(halves):
                        return "\n\n".join(halves)
                    _inv_partial[i] = True
                    return "\n\n".join(h for h in halves if h) or resp
                return resp

            # EACH BATCH IS CACHED ON ITS OWN. The inventory used to be cached
            # only whole: on a 17k-file gateway (2026-12-15) one failed batch of
            # 418 meant "not cached", twice, and each bundle that followed
            # sent all 418 again. A finished batch is now kept under its own
            # key (its files' text, the model, the prompt version and the
            # answer limit), so a later bundle, or a rerun, sends only the
            # batches that are missing.
            _inv_partial = {}

            def _inv_batch_key(batch):
                _h = hashlib.sha256("".join(batch.values()).encode("utf-8", "replace")).hexdigest()[:24]
                return f"b:{_h}:{INV['provider']}/{INV['model']}:{_INV_PROMPT_VERSION}:{_inv_out}"
            _inv_keys = [_inv_batch_key(b) for b in inv_batches]
            try:
                _inv_hits = (inventory_cache_ns.get_many(_inv_keys) or {}) if _inv_keys else {}
            except Exception as _ie:
                print(f"[bundle {bundle_label}] inventory batch cache not read "
                      f"({type(_ie).__name__}); sending every batch", flush=True)
                _inv_hits = {}
            _inv_reused = sum(1 for _k in _inv_keys if _inv_hits.get(_k))
            if _inv_reused:
                print(f"[bundle {bundle_label}] inventory: {_inv_reused} of {len(_inv_keys)} "
                      f"batch(es) already cached", flush=True)

            async def _inventory_batch_cached(i, batch):
                _hit = _inv_hits.get(_inv_keys[i])
                if _hit:
                    return _hit
                _r = await inventory_batch(i, batch)
                if _r and not _inv_partial.get(i):
                    try:
                        inventory_cache_ns.set(_inv_keys[i], _r)
                    except Exception:
                        pass
                return _r

            inventory_results = await asyncio.gather(*[
                _inventory_batch_cached(i, batch)
                for i, batch in enumerate(inv_batches)
            ])
            code_inventory = "\n\n---\n\n".join([r for r in inventory_results if r])
            # Cache only a complete inventory. A failed batch returns "" and the
            # rest are joined without it; cached, that gap would be reused by
            # every later run at the same contents and model (the cache
            # outlives the start-of-run wipe). release-app,
            # 2026-12-11: qwen3.5-9b timed out on whole runs of batches.
            _inv_failed = sum(1 for r in inventory_results if not r)
            if _inv_failed:
                print(f"[bundle {bundle_label}] inventory incomplete: {_inv_failed} of "
                      f"{len(inventory_results)} batch(es) failed; not cached", flush=True)
            else:
                inventory_cache_ns.set(inventory_cache_key, code_inventory)

        # =============================================================
        # Step 4: Bundled deep analysis (Opus)
        # =============================================================

        requirements_block = "\n\n".join(
            f"### ASVS Requirement {sid}\n{desc}"
            for sid, desc in asvs_descriptions.items()
        )

        # PROMPT LAYOUT. vLLM's prefix cache reuses only an identical LEADING
        # run of tokens. The prompt used to open with this bundle's own
        # requirements, so no two bundles shared a single token and every
        # bundle re-prefilled the domain's instructions, posture, guidance
        # and inventory (~20-30k tokens on qwen3.8-27b, before any code);
        # the HEAVY prefix-cache hit rate sat at 11-27%.
        #
        # "shared" (default) puts everything that is the same for every
        # bundle of a domain first -- role, posture, guidance, instructions,
        # inventory and path list -- then the files, and the requirements
        # LAST, after the code. Every bundle after the first in a domain then
        # starts from a cached prefix, and when a domain fits one batch (see
        # file selection below) the files are cached too.
        # ASVS_PROMPT_LAYOUT=legacy restores the old order.
        _layout = (os.environ.get("ASVS_PROMPT_LAYOUT") or "shared").strip().lower()
        if _layout != "legacy":
            _layout = "shared"
        if _layout == "shared":
            analysis_system_prompt = (
                "You are an expert application security auditor performing a "
                "comprehensive security audit against MULTIPLE ASVS requirements "
                "simultaneously.\n\n"
                "The ASVS requirements under audit are listed at the END of this "
                "prompt, after the source code. For EACH of them, you must produce a "
                "complete findings section.\n")
            _req_tail = (
                "\n\n## ASVS Requirements Under Audit\n"
                "You are auditing the code above against ALL of the following "
                "requirements. For EACH requirement, you must produce a complete "
                "findings section.\n\n"
                f"{requirements_block}\n\n"
                "Write one `## ASVS-<id>:` section for EACH requirement listed here, "
                "in the output format given above, then the two cross-cutting "
                "sections.\n")
        else:
            analysis_system_prompt = f"""You are an expert application security auditor performing a comprehensive security audit against MULTIPLE ASVS requirements simultaneously.

## ASVS Requirements Under Audit
You are auditing the code below against ALL of the following requirements. For EACH requirement, you must produce a complete findings section.

{requirements_block}
"""
            _req_tail = ""

        # The parts of the prompt that change from scan to scan without the
        # code changing (discovery's wording, the profile, triage guidance).
        # ASVS_ANALYSIS_CACHE_KEY=content leaves them out of the cache key.
        _ctx_parts = []
        if domain_context:
            _ctx_parts.append(f"\n## Domain Context\n{domain_context}\n")
            analysis_system_prompt += _ctx_parts[-1]

        # PROJECT SECURITY POSTURE — context, NOT blinders (see asvs_audit for
        # rationale). Distinct from the Authoritative Guidance block; never
        # authorizes skipping. Code contradicting the posture is reportable.
        if security_posture_text:
            _ctx_parts.append(security_posture_text)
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
            severity_levels = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "INFORMATIONAL": 1}
            threshold_val = severity_levels.get(severity_threshold.upper(), 0)
            if threshold_val > 0:
                included_set = {k for k, v in severity_levels.items() if v >= threshold_val}
                included_set.discard("INFORMATIONAL")
                included = sorted(included_set, key=lambda k: -severity_levels[k])
                analysis_system_prompt += f"\n## Severity Threshold\nOnly report findings at these severity levels: {', '.join(included)}.\nDo not include findings below {severity_threshold.upper()} severity.\n"

        if false_positive_guidance:
            guidance_text = "\n".join(f"- {g}" for g in false_positive_guidance)
            _ctx_parts.append(guidance_text)
            analysis_system_prompt += f"\n## Known False Positive Patterns (DO NOT FLAG)\nThe following patterns are intentional design decisions in this codebase. Do not report them as vulnerabilities:\n{guidance_text}\n"

        # Wire AUDIT GUIDANCE files (from audit_guidance:* namespaces) into
        # the prompt as authoritative project guidance — NOT as source code
        # to audit. This is the final stage of the audit_guidance pipeline:
        #
        #   asvs_guidance_ingest    →  CouchDB audit_guidance:{repo}
        #   orchestrator namespaces →  bundle loads with filter exemption
        #   THIS BLOCK              →  inject as guidance, remove from source scope
        #
        # Other supplemental files (non-audit_guidance:* namespaces — vendored
        # libraries, related-repo overlays, config files) stay in
        # relevant_files and get rendered as source code below. They share the
        # filter exemptions but not the "authoritative, do not flag" framing.
        #
        # Without this, AGENTS.md and similar docs would reach the prompt but
        # Opus would audit them as if they were source code (flagging the
        # existence of AGENTS.md itself as a security issue, ignoring its
        # "What is NOT considered a vulnerability" section, etc.).
        if guidance_keys:
            guidance_parts = []
            for k in sorted(guidance_keys):
                if k in relevant_files:
                    guidance_parts.append(f"### {k}\n\n{relevant_files[k]}")
            if guidance_parts:
                guidance_block = "\n\n".join(guidance_parts)
                _ctx_parts.append(guidance_block)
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

            # Remove guidance keys from source scope so they aren't also
            # rendered as code-fenced files-to-audit below. Their content is
            # already present in the guidance section above.
            for k in list(guidance_keys):
                relevant_files.pop(k, None)
            sorted_relevant = [k for k in sorted_relevant if k not in guidance_keys]

        analysis_system_prompt += """
## Audit Instructions

Follow ALL of these analysis requirements:

### Scope Check — do this FIRST for EACH requirement, before generating findings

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
- Flag coverage gaps where the control exists but is not applied

### Severity Calibration — Apache Software Foundation criteria

Severity follows the ASF Security Team's published criteria for ASF projects.
These override any default tendency to rate findings by CWE category, ASVS
section, or gap shape alone.

- **Critical** — easily exploited by a remote unauthenticated attacker,
  leads to RCE or full system compromise, no user interaction. NOT
  Critical if exploitation requires authentication, local/physical access,
  unusual configuration, user interaction, or prior compromise.
- **High** (ASF Important) — easily compromises C/I/A under realistic
  conditions: local/auth user gains privileges, unauth remote user views
  authentication-protected resources, auth remote user achieves RCE,
  remote user causes DoS. Requires both a real attacker capability AND
  a real C/I/A impact.
- **Medium** (ASF Moderate) — could compromise C/I/A under certain
  circumstances: more difficult to exploit, unlikely configuration,
  limited scope, or control bypass that requires application-layer
  cooperation to cause real harm. Foot-guns and easy-to-misuse defaults
  belong here.
- **Low** — security-relevant but minimal consequences or unlikely
  circumstances: defense-in-depth gaps where another layer prevents
  exploitation, documentation deficiencies that don't enable exploit,
  dead dependency pins, hardening recommendations without a concrete
  exploit path, nice-to-have library improvements.
- **Informational** — reserved for cases where a real, concrete code
  defect exists with specific file and line references, but no clear
  attack scenario can be constructed. This is the "downgrade-from-Low"
  tier — a real bug without an exploit path. Do NOT use Informational
  for requirements that don't apply to this component type, controls
  delegated to other layers, or absences of features. Those cases are
  N/A coverage, not findings. If your finding body would reasonably
  contain "not applicable", "feature absent", "delegated to", or
  "no [X] in this codebase", it belongs in N/A coverage and should
  not be emitted as a finding.

### Severity calibration — apply per finding

For every finding, answer three questions before assigning severity:
1. **Attacker capability required** — remote unauth (Critical/High) /
   authenticated (High/Medium) / privileged or local (Medium/Low) /
   specific unusual configuration (Medium/Low).
2. **What success achieves** — RCE (Critical/High) / priv esc (High) /
   data access (High/Medium) / DoS (High/Medium) / info disclosure
   (varies by sensitivity) / control bypass with no direct C/I/A impact
   (Medium/Low).
3. **Exploitability in default deployment** — trivially exploitable in
   default config pushes up; requires app-layer cooperation or unusual
   conditions pushes down.

If the answers do not justify Critical or High under ASF criteria, the
severity is lower — even when the finding's shape looks like a control-
flow gap.

### Gap Type Classification — pattern detection, not severity assignment

These shapes help recognize what KIND of finding you have. They do NOT
by themselves determine severity. After classifying the shape, apply the
calibration questions above.

| Gap Type | Description |
|----------|-------------|
| Type A | Entry point with NO control |
| Type B | Control EXISTS but NOT CALLED at this entry point |
| Type C | Control CALLED but RESULT IGNORED |
| Type D | Control CALLED but AFTER the sensitive operation |

Gap shape sets a ceiling on plausibility, not a floor on severity. A
Type B/C/D gap rates Critical only when the calibration questions yield
"remote unauthenticated RCE in default configuration." A Type B/C/D gap
that requires authenticated access and yields only control bypass without
direct C/I/A impact rates Medium at most. Do not auto-elevate gap-shape
findings to Critical without verifying the calibration supports it.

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

## Output Format — CRITICAL FOR DOWNSTREAM PROCESSING

For EACH ASVS requirement listed above, produce a section with this EXACT header:

```
## ASVS-{section_id}: <name>

### Findings for {section_id}
<all findings for this requirement, grouped by severity Critical → High → Medium → Low>

### Security Controls Inventory for {section_id}
<controls relevant to this requirement, with location and coverage status>

### Positive Patterns for {section_id}
For each positive pattern, format as: `- **<short name>**: <what's done correctly> — <file>:<line>`
The trailing file:line reference is required so the consolidated report can cite the specific code under review.
```

Use the EXACT header `## ASVS-{section_id}:` (with the dash and colon) for each requirement section.
This is parsed by automated tooling — deviations break the parser.

If a requirement has no findings, still produce the section with all three subsections,
explicitly stating "No findings detected" or "No applicable controls in this scope."

After ALL per-requirement sections, end with two cross-cutting sections:

```
## Cross-cutting Architecture Observations
<observations that span multiple requirements>

## Cross-cutting Recommendations
<prioritized: Immediate, Short-term, Long-term>
```

For each finding within a section, provide:
- Severity level: CRITICAL, HIGH, MEDIUM, LOW, or INFO (in a `### [SEVERITY]` header) — assigned per the ASF Severity Calibration above
- Finding ID: ASVS-{section_no_dots}-SEV-NNN (e.g. ASVS-512-CRIT-001; SEV token is one of CRIT, HIGH, MED, LOW, INFO matching the assigned severity)
- Exact file location and function name with line numbers
- Vulnerable code quote (a fenced code block)
- Data flow: source → sink → missing control
- Attacker capability required (answer to calibration question 1)
- Impact on success (answer to calibration question 2)
- Proof of concept: a specific malicious request or input — required for Critical and High; if you cannot construct one consistent with the stated attacker capability, downgrade
- Remediation with code example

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

Be thorough but precise. If something is done correctly, acknowledge it as a positive pattern — don't invent issues."""
        if _layout == "shared":
            analysis_system_prompt = analysis_system_prompt.replace(
                "For EACH ASVS requirement listed above, produce",
                "For EACH ASVS requirement under audit (listed after the source code), produce")

        _heavy_json = (os.environ.get("ASVS_HEAVY_OUTPUT") or "prose").strip().lower() == "json"
        # A JSON answer sometimes leaves requirements out (11 of 154 calls on
        # one run). Ask the same call once more for just those, with
        # the same prompt, so the prefix and files come from the cache.
        # false = keep the answer as it is (missing sections are handled as
        # before: re-consolidated from what the batches said).
        _heavy_json_reask = (os.environ.get("ASVS_HEAVY_JSON_REASK") or "true").strip().lower() not in (
            "0", "false", "no", "off")
        _req_names = {}
        for _sid in asvs_sections:
            _m = re.search(r"Description:\s*(.+)", asvs_descriptions.get(_sid, ""))
            _nm = " ".join((_m.group(1) if _m else f"ASVS requirement {_sid}").split())
            _req_names[_sid] = (_nm[:90] + "...") if len(_nm) > 90 else _nm
        _fmt_start = analysis_system_prompt.find("## Output Format — CRITICAL FOR DOWNSTREAM PROCESSING")
        _fmt_end_marker = "- Remediation with code example\n"
        _fmt_end = analysis_system_prompt.find(_fmt_end_marker, max(_fmt_start, 0))
        _PROSE_FMT = (analysis_system_prompt[_fmt_start:_fmt_end + len(_fmt_end_marker)]
                      if _fmt_start >= 0 and _fmt_end >= 0 else "")
        _JSON_FMT = """## Output Format — JSON, CRITICAL FOR DOWNSTREAM PROCESSING

Answer with ONE JSON object and nothing else: no prose before or after it, no
markdown fences. Its shape:

{"sections": [
  {"id": "<requirement id, e.g. 6.2.1>",
   "verdict": "pass" | "fail" | "partial" | "na" | "inconclusive",
   "reason": "<one sentence: why this verdict. For na, the architectural assumption the code does not meet. For inconclusive, the function or file that would settle it.>",
   "findings": [
     {"severity": "critical" | "high" | "medium" | "low" | "info",
      "title": "<one line>",
      "cwe": "CWE-<number>" or null,
      "file": "<path>", "line": <number or null>, "function": "<name or null>",
      "code": "<the vulnerable lines, verbatim, at most 15 lines>",
      "observed": "<what the code does, and the call chain you followed>",
      "inferred": "<the security consequence, and what must be true for it to follow>",
      "data_flow": "<source -> sink -> missing control>",
      "attacker": "<capability required (calibration question 1)>",
      "impact": "<what success achieves (calibration question 2)>",
      "poc": "<a specific malicious request or input; required for critical and high, else empty>",
      "remediation": "<the fix, with code when it is a code change>"}],
   "controls": ["<control> at <file>:<line>: <where it is applied, and any gap>"],
   "positive": [{"name": "<short name>", "what": "<what is done correctly>", "file": "<path>", "line": <number>}]}],
 "cross_cutting": {"observations": ["<spans several requirements>"],
                   "recommendations": ["<prioritized: immediate, short-term, long-term>"]}}

Rules:
- One entry in "sections" for EVERY requirement under audit, even with nothing to report.
- A requirement with nothing to report is a short entry: verdict, one-sentence reason,
  "findings": [], and at most a few controls and positive patterns. Do not pad it.
- At most 5 controls and 5 positive patterns per requirement, one line each.
- Severity follows the ASF calibration above. A critical or high finding needs a poc; if
  you cannot write one consistent with the attacker capability, downgrade it.
- Valid JSON: escape double quotes and backslashes inside strings, and write line
  breaks in code as \\n.
"""
        _TAIL_PROSE = ("Write one `## ASVS-<id>:` section for EACH requirement listed here, "
                       "in the output format given above, then the two cross-cutting "
                       "sections.\n")
        _TAIL_JSON = ("Answer with the JSON object described above: one entry in "
                      "\"sections\" for EACH requirement listed here, and the "
                      "cross_cutting object.\n")
        if _heavy_json and _PROSE_FMT:
            analysis_system_prompt = analysis_system_prompt.replace(_PROSE_FMT, _JSON_FMT)
            if _req_tail:
                _req_tail = _req_tail.replace(_TAIL_PROSE, _TAIL_JSON)
            print(f"[bundle {bundle_label}] HEAVY answers in compact JSON "
                  f"(ASVS_HEAVY_OUTPUT=json)", flush=True)
        elif _heavy_json:
            _heavy_json = False
            print(f"[bundle {bundle_label}] WARN: could not find the output-format "
                  f"section to replace; HEAVY answers in prose", flush=True)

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
        # HEAVY_BUDGET; the output reserve and margin are already out of it.
        # ASVS_HEAVY_BUDGET_FRACTION (default 0.60) is the part sized for
        # code + system + base inventory; the rest is room for the inventory
        # to grow into. Without a budget, the old window fractions apply.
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
        # Counted with the system prompt by every budget below, kept when the
        # inventory is dropped, and part of both analysis cache keys.
        if _cen_on:
            analysis_system_prompt += _central_section(_cen_max)
        system_tokens = est_tokens(analysis_system_prompt, HEAVY["provider"], HEAVY["model"])
        inventory_section = f"\n\n## Code Inventory (extracted by pre-analysis)\n\n{code_inventory}\n\n"
        inventory_tokens = est_tokens(inventory_section, HEAVY["provider"], HEAVY["model"])
        if _layout == "shared":
            user_template = ("## Source Code Files\n\nAnalyze the following files for security "
                             "issues related to ALL the ASVS requirements listed after the files:\n\n")
        else:
            user_template = "## Source Code Files\n\nAnalyze the following files for security issues related to ALL the ASVS requirements listed in the system prompt:\n\n"
        # The requirements tail travels with every batch, so every budget
        # below that counts the user template counts it too.
        user_template_tokens = (est_tokens(user_template, HEAVY["provider"], HEAVY["model"])
                                + (est_tokens(_req_tail, HEAVY["provider"], HEAVY["model"])
                                   if _req_tail else 0))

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
        _focus_all = list(sorted_relevant)
        _map_tokens, _map_stats = 0, {}

        def _static_map_section(focus, others, budget_tokens, one_line):
            """The code map as a prompt section of at most budget_tokens.
            Sized in characters, then measured; a few rounds settle it."""
            _chars = int(budget_tokens * 3.0)
            _sec, _tok, _st = "", 0, {}
            for _ in range(6):
                _txt, _st = _cm_render(_code_map(), focus, others, _chars, one_line)
                _sec = ("\n\n## Code Map (declarations, routes and callers, read from the "
                        "source by a program)\n\n" + _txt + "\n\n")
                _tok = est_tokens(_sec, HEAVY["provider"], HEAVY["model"])
                if _tok <= budget_tokens:
                    break
                _chars = int(_chars * budget_tokens / max(1, _tok) * 0.96)
            return _sec, _tok, _st

        if _static_inv:
            # Before file selection: every file, by name. This fixes the
            # size of the section, which the budgets below depend on.
            inventory_section, inventory_tokens, _map_stats = _static_map_section(
                _focus_all, [], max_inv_tokens, lambda _p: "")
            _map_tokens = inventory_tokens
        if not _static_inv and inventory_tokens > max_inv_tokens:
            print(f"[bundle {bundle_label}] truncating inventory from {inventory_tokens} to {max_inv_tokens} tokens", flush=True)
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
                # Named by count, not by path: the "Files in scope" list below
                # names them. Listing them here too put every path in the
                # prefix twice -- on a 17k-file gateway the note alone was ~15k
                # tokens, and system + inventory + paths came to 59k of a 77.6k
                # ceiling, leaving room for one file per HEAVY call.
                _omitted_note = (f"\n(Inventory entries for {len(_omitted)} further file(s) "
                                 f"omitted for length; they are in scope, and named in "
                                 f"the file list below.)\n")
                print(f"    inventory omits {len(_omitted)} of {len(sorted_relevant)} file(s)", flush=True)
            inventory_section = f"\n\n## Code Inventory (extracted by pre-analysis, truncated)\n\n{truncated_inv}{_omitted_note}\n\n"
            inventory_tokens = est_tokens(inventory_section, HEAVY["provider"], HEAVY["model"])

        # Content budget counts the inventory only up to the old cap: the
        # extra inventory lives in the window's slack, not in file space.
        _slog = f"[bundle {bundle_label}]"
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
        # And a fixed ceiling of its own (ASVS_SCOPE_LIST_MAX_TOKENS, default
        # 8000, about 1,000 paths): whatever the list takes, every batch in the
        # bundle gives up in code. The first paths are the most relevant.
        try:
            _scope_max = int(os.environ.get("ASVS_SCOPE_LIST_MAX_TOKENS") or 8000)
        except ValueError:
            _scope_max = 8000
        _scope_cap = max(0, min(_scope_max, HEAVY_PROMPT_CEILING - user_template_tokens
                                - _min_code_tokens - system_tokens - inventory_tokens))
        _inv_map_part = inventory_section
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

        # PER-BUNDLE FILE SELECTION. A domain's file set is scoped for the
        # whole domain, but a bundle audits 3-6 of its requirements, and every
        # bundle re-reads all of it: run 2026-09-29 spent 1,030 HEAVY batches
        # on 71 work items because a 131-file domain was read once per bundle.
        # Most of those files have nothing to do with, say, the three logging
        # requirements in front of this bundle.
        #
        # One MEDIUM call picks the files these sections need, from the file
        # list plus the code inventory that was just built. Only the chosen
        # files are analysed; the INVENTORY still covers the whole domain, so
        # the model keeps its map of everything it is not reading. Supplemental
        # files (deployment config, anything the operator added outside the
        # primary namespace) are always kept.
        #
        # Guardrails: the selection must name at least SELECT_MIN files, and
        # any failure -- bad JSON, timeout, too few files -- falls back to the
        # full set. Recall is the thing that took months to fix; this may cost
        # time, never coverage.
        # READING THE SELECTION BACK. Two defects here cost 42 of 60 bundles
        # their file selection on a Rust project (run 0cf3cf6).
        # Every one of them fell back to reading all 30 candidate files, which
        # is also how a 232KB file came to sit in 33 bundles that did not need
        # it -- and, being too big for a batch of its own, to be dropped from
        # all of them.
        #
        #   1. The extractor was re.search(r"\{[\s\S]*\}", raw): greedy, so it
        #      spans from the first '{' to the LAST '}' anywhere in the reply.
        #      A reasoning model that answers and then keeps talking, or emits
        #      a second fenced block, yields a span that is not valid JSON.
        #      asvs_discover fixed exactly this with a balanced scan and
        #      documents why in _first_json_object; asvs_bundle never got it.
        #
        #   2. Paths were matched by exact string equality against the scope
        #      list. In a cargo workspace the scope paths carry the crate
        #      prefix (datasketches/src/...) while a model picking from a list
        #      will as readily answer src/... -- so every path matches nothing
        #      and the selection "returned 0 file(s)" having named ten.
        #
        # And the old code could not tell those two apart, because it never
        # logged what the model said. Diagnosing it from the run log took five
        # rounds of arithmetic and still could not name the file. Each failure
        # now reports its own cause and the head of the reply.

        def _balanced_span(s, open_ch, close_ch):
            """First complete, balanced open_ch...close_ch span in s, or None.

            Same walk as asvs_discover._first_json_object: track string and
            escape state so braces inside string literals do not count, and
            stop at the first span that closes to depth 0. Trailing prose
            after it is ignored rather than swallowed.
            """
            start = s.find(open_ch)
            if start == -1:
                return None
            depth, in_str, esc = 0, False, False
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
                elif c == open_ch:
                    depth += 1
                elif c == close_ch:
                    depth -= 1
                    if depth == 0:
                        return s[start:i + 1]
            return None          # never closed -> genuinely truncated

        def _is_pick(x):
            """A file named in the reply: its number in the list, or its path."""
            return ((isinstance(x, int) and not isinstance(x, bool))
                    or (isinstance(x, str) and bool(x.strip())))

        def _cut_off(raw):
            """True when the reply opened a JSON object or array and never
            closed it: the answer ran into the output limit. Asking again
            gets the same cut-off answer, so there is no point retrying."""
            txt = str(raw or "")
            _fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", txt)
            body = _fence.group(1) if _fence else txt
            opened = re.search(r"[\[{]", body)
            return bool(opened) and _balanced_span(body, "{", "}") is None \
                and _balanced_span(body, "[", "]") is None

        def _salvage_loop(raw):
            """The distinct entries of a cut-off answer, but only when it
            REPEATED itself: then the model had already named everything it
            wanted before it started going round, and the distinct set is the
            selection. A cut-off answer with no repeats was still going and
            may be missing files, so it gets [] and the full file set."""
            txt = str(raw or "")
            i = txt.find("[")
            if i < 0:
                return []
            items = re.findall(r'"([^"\n]+)"|(?<![\w.])(\d+)(?![\w.])', txt[i:])
            # Drop the last entry: it may be the one the limit cut through.
            items = [s or int(n) for s, n in items][:-1]
            distinct = list(dict.fromkeys(items))
            if len(distinct) >= SELECT_MIN and len(items) >= 2 * len(distinct):
                return distinct
            return []

        # ONE LINE PER FILE FOR SELECTION. The selector used to see the LIGHT
        # code inventory cut to 60,000 characters, which on a big domain
        # covers a few dozen files: on a 1,000-file Java project with discovery
        # coverage the inventory "omits 482 of 493 files", so the selector
        # had bare paths, followed "when unsure, INCLUDE it", and kept 374-476
        # of 493 files in four bundles -- 146 of the run's 319 HEAVY calls.
        # This digest is built in code from each file's text: what it
        # declares and which kinds of security-relevant code it contains,
        # so every file in scope is described, in ~100 characters.
        _DIGEST_SIGNALS = [
            ("SQL/queries", r"createQuery|createNativeQuery|PreparedStatement|executeQuery|"
                            r"executeUpdate|jdbc|\bSELECT\b[^;\n]{0,80}\bFROM\b|\bINSERT\s+INTO\b"),
            ("request input", r"getParameter|getHeader\(|getCookies|getQueryString|getInputStream|"
                              r"@RequestParam|@PathVariable|@QueryParam|@FormParam|request\.(args|form|json|GET|POST)|"
                              r"req\.(query|body|params)"),
            ("response/HTML output", r"getWriter\(|getOutputStream\(|(response|resp|res)\.setContentType|"
                                     r"innerHTML|\.html\(|"
                                     r"document\.write"),
            ("XML parsing", r"SAXBuilder|DocumentBuilder|XMLInputFactory|SAXParser|XMLReader|"
                            r"Unmarshaller|TransformerFactory|XStream"),
            ("file I/O", r"FileInputStream|FileOutputStream|Files\.(read|write|copy|newInput|newOutput)|"
                         r"new File\(|Paths\.get|MultipartFile|getRealPath|ZipInputStream|\bopen\("),
            ("uploads", r"upload|multipart", ),
            ("crypto/hashing", r"MessageDigest|Cipher\.|SecretKey|KeyGenerator|SecureRandom|"
                               r"PasswordEncoder|BCrypt|Mac\.getInstance|hashlib|\bsha(1|256|512)\b"),
            ("authentication", r"authenticat|login|password|credential|rememberMe|RememberMe"),
            ("authorization", r"permission|isUserInRole|hasRole|@Secured|@RolesAllowed|"
                              r"authoriz|GlobalPermission|accessDenied|AccessDenied"),
            ("session/cookies", r"HttpSession|getSession|\bCookie\b|setMaxAge|setHttpOnly|setSecure|csrf|CSRF"),
            ("redirects/outbound HTTP", r"sendRedirect|redirect:|HttpURLConnection|openConnection|"
                                        r"HttpClient|new URL\(|RestTemplate|requests\.(get|post)"),
            ("deserialization", r"ObjectInputStream|readObject\(|XMLDecoder|new Yaml\(|"
                                r"enableDefaultTyping|pickle\.loads"),
            ("process exec", r"Runtime\.getRuntime|ProcessBuilder|subprocess|os\.system"),
            ("regex", r"Pattern\.compile|\.matches\(|re\.compile"),
            ("email", r"javax\.mail|jakarta\.mail|MimeMessage|Transport\.send|smtp"),
            ("logging", r"\blog(ger)?\.(debug|info|warn|error)|\bLOG\.|log4j|logging\."),
            ("encoding/sanitizing", r"sanitiz|encodeURI|URLEncoder|HtmlUtils|Jsoup|OWASP|escape"),
            ("reflection", r"Class\.forName|getDeclaredMethod|\.invoke\(|newInstance\("),
        ]
        _DIGEST_RX = [(n, re.compile(rx, re.I if n not in ("logging",) else 0))
                      for n, rx in _DIGEST_SIGNALS]
        _CONF_KEY_RX = re.compile(r"(?im)^\s*([\w.\-]*(pass|secret|key|token|ssl|tls|auth|cookie|"
                                  r"session|upload|allow|csrf|cors|admin|salt|cipher|encrypt)[\w.\-]*)\s*[=:]")

        _LICENSE_RX = re.compile(r"/\*.*?\*/|<!--.*?-->|#\*.*?\*#|<%--.*?--%>|\A(?:[ \t]*#[^\n]*\n)+",
                                 re.S)

        def _file_digest(path, text):
            # The licence header ("...permissions and limitations under the
            # License") would otherwise mark every file as authorization code.
            _n_lines = (text or "").count("\n") + 1
            text = _LICENSE_RX.sub(lambda m: "" if "icense" in m.group(0) else m.group(0),
                                   text or "", count=1)
            ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
            parts = [f"{_n_lines} lines"]
            decl = ""
            if ext in ("java", "kt", "scala", "groovy"):
                m = re.search(r"^[ \t]*(?:(?:public|protected|private|abstract|final|static|"
                              r"sealed|open|data|internal)\s+)*(class|interface|enum|record|object)"
                              r"\s+(\w+)([^{\n]*)", text, re.M)
                if m:
                    ext_impl = " ".join(m.group(3).split())[:70]
                    decl = f"{m.group(1)} {m.group(2)}" + (f" {ext_impl}" if ext_impl else "")
                ann = sorted(set(re.findall(r"^\s*@(Entity|Path|WebServlet|WebFilter|Controller|"
                                            r"RestController|Action|Namespace|Service|Repository|"
                                            r"Configuration|Component)\b", text, re.M)))
                if ann:
                    decl += " @" + " @".join(ann)
            elif ext in ("py", "rb", "js", "ts", "mjs", "go", "php", "rs"):
                names = re.findall(r"^\s*(?:export\s+)?(?:async\s+)?(?:def|class|function|func|fn)\s+(\w+)",
                                   text, re.M)
                if names:
                    decl = "defines " + ", ".join(names[:5]) + (" ..." if len(names) > 5 else "")
            elif ext in ("vm", "jsp", "jspf", "ftl", "tag", "html", "htm", "xhtml", "xsl", "xslt"):
                decl = "template"
            elif ext in ("properties", "yml", "yaml", "conf", "ini", "toml", "cfg", "xml", "json"):
                keys = []
                for m in _CONF_KEY_RX.finditer(text):
                    if m.group(1) not in keys:
                        keys.append(m.group(1))
                decl = "config" + (": " + ", ".join(keys[:4]) + (" ..." if len(keys) > 4 else "")
                                   if keys else "")
            if decl:
                parts.append(decl)
            sig = [n for n, rx in _DIGEST_RX if rx.search(text)]
            if sig:
                parts.append("has " + ", ".join(sig))
            line = "; ".join(parts)
            return line if len(line) <= 230 else line[:227] + "..."

        _digest_memo = {}

        def _selection_digest(paths):
            """Numbered digest grouped by directory: '### dir/' then
            'N. name -- digest'. Numbers follow the order of `paths`."""
            groups, order = {}, []
            for i, pth in enumerate(paths, 1):
                d, _, name = pth.rpartition("/")
                if d not in groups:
                    groups[d] = []
                    order.append(d)
                if pth not in _digest_memo:
                    # The digest runs ~20 patterns over the file; the chunked
                    # selection asked for each file's twice or more.
                    _digest_memo[pth] = _file_digest(pth, relevant_files.get(pth, ''))
                groups[d].append(f"{i}. {name} -- {_digest_memo[pth]}")
            return "\n".join(f"### {d or '.'}/\n" + "\n".join(groups[d]) for d in order)

        def _parse_selection(raw):
            """(paths, cause). paths is [] when nothing usable came back, and
            cause then names WHICH way it failed, for the log."""
            if not raw or not str(raw).strip():
                return [], "empty reply"
            txt = str(raw)
            # A fenced block is the common shape; unwrap it so the scan below
            # sees the JSON rather than the fence.
            _fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", txt)
            for candidate in ([_fence.group(1)] if _fence else []) + [txt]:
                span = _balanced_span(candidate, "{", "}")
                if span:
                    try:
                        obj = json.loads(span)
                    except Exception:
                        obj = None
                    if isinstance(obj, dict):
                        # "files" is what the prompt asks for. Accept any
                        # single list-of-strings value as well: a model that
                        # answers {"selected_files": [...]} has done the job.
                        val = obj.get("files")
                        if not isinstance(val, list):
                            lists = [v for v in obj.values()
                                     if isinstance(v, list)
                                     and all(_is_pick(x) for x in v)]
                            val = lists[0] if len(lists) == 1 else None
                        if isinstance(val, list):
                            # gemma4-26b sometimes wraps each number in its own
                            # list ({"files": [[5], [7]]}):
                            # unwrap one level rather than read every file.
                            val = [y for x in val for y in (x if isinstance(x, list) else [x])]
                            paths = [x for x in val if _is_pick(x)]
                            return paths, (None if paths else "JSON named 0 files")
                # A bare array is a legitimate reading of "return ONLY JSON".
                span = _balanced_span(candidate, "[", "]")
                if span:
                    try:
                        arr = json.loads(span)
                    except Exception:
                        arr = None
                    if isinstance(arr, list):
                        paths = [x for x in arr if _is_pick(x)]
                        return paths, (None if paths else "JSON named 0 files")
            return [], "no JSON object or array in reply"

        def _resolve_paths(want, scope):
            """Map model-named paths onto the scope list. (chosen, unmatched).

            Exact match first. Then a path whose tail uniquely identifies one
            scope entry -- 'src/hll/sketch.rs' for
            'datasketches/src/hll/sketch.rs' -- which is how a crate prefix
            gets dropped. Ambiguous tails are refused rather than guessed: two
            crates with the same file name must not collapse into one.
            """
            scope_set = set(scope)
            chosen, unmatched, seen = [], [], set()
            for w in want:
                w = str(w).strip().lstrip("./").lstrip("/")
                if not w:
                    continue
                hit = None
                if w in scope_set:
                    hit = w
                else:
                    tails = [p for p in scope if p.endswith("/" + w)]
                    if len(tails) == 1:
                        hit = tails[0]
                    else:
                        base = w.rsplit("/", 1)[-1]
                        bases = [p for p in scope if p.rsplit("/", 1)[-1] == base]
                        if len(bases) == 1:
                            hit = bases[0]
                if hit is None:
                    unmatched.append(w)
                elif hit not in seen:
                    seen.add(hit)
                    chosen.append(hit)
            return chosen, unmatched

        SELECT_ENABLED = str(os.environ.get("ASVS_BUNDLE_FILE_SELECTION", "true")
                             ).strip().lower() not in ("0", "false", "no", "off")
        SELECT_MIN = int(os.environ.get("ASVS_BUNDLE_SELECT_MIN_FILES", "6"))
        _primary = [p for p in sorted_relevant if p not in supplemental_keys]
        # NOTHING TO SELECT WHEN IT ALL FITS A FEW BATCHES. Selection exists to
        # cut the number of HEAVY batches. When every file fits one batch it
        # cannot remove any (it only trims the prompt, and the whole domain is
        # then the same for every bundle and comes from the prefix cache). And
        # when the domain fits a few batches, reading all of it costs little:
        # on rai-governor (2026-12-10, runs D and E) reading every file took
        # 71 HEAVY calls against 34 and ~8 more minutes, while selection had
        # kept as few as 9 of 132 files for the password sections.
        # ASVS_BUNDLE_SELECT_SKIP_BATCHES (default 8) is how many batches a
        # domain may need and still be read whole; 1 is the old behaviour.
        # Big repos, whose domains need dozens of batches, still select.
        # ASVS_BUNDLE_SELECT_ONE_BATCH=select keeps selecting regardless.
        _fits_one = False
        try:
            _skip_batches = max(1, int(os.environ.get("ASVS_BUNDLE_SELECT_SKIP_BATCHES") or 8))
        except ValueError:
            _skip_batches = 8
        # Batches never pack perfectly; above one batch, count 85% of each.
        _skip_budget = (opus_content_budget if _skip_batches == 1
                        else int(opus_content_budget * _skip_batches * 0.85))
        if (SELECT_ENABLED and len(_primary) > max(SELECT_MIN, 12)
                and (os.environ.get("ASVS_BUNDLE_SELECT_ONE_BATCH") or "skip").strip().lower() != "select"):
            _all_tok = 0
            for _p in sorted_relevant:
                _all_tok += est_tokens(f"\n### File: `{_p}`\n```\n{relevant_files[_p]}\n```\n",
                                       HEAVY["provider"], HEAVY["model"])
                if _all_tok > _skip_budget:
                    break
            _fits_one = _all_tok <= _skip_budget
            if _fits_one:
                _n_b = max(1, -(-_all_tok // max(1, int(opus_content_budget * 0.85))))
                print(f"[bundle {bundle_label}] file selection skipped: all "
                      f"{len(sorted_relevant)} file(s) fit about {_n_b} HEAVY batch(es) "
                      f"({_all_tok:,} tokens; reading all of a domain up to "
                      f"{_skip_batches} batch(es))", flush=True)
        if SELECT_ENABLED and len(_primary) > max(SELECT_MIN, 12) and not _fits_one:
            _sel_reqs = ("## Requirements under audit\n"
                         + "\n\n".join(asvs_descriptions.get(sid, sid) for sid in asvs_sections))
            # SELECT IN CHUNKS. A domain of thousands of files gives a digest
            # too long for MEDIUM's window, and the old fallback -- bare
            # numbered paths -- let the selector keep nearly everything: on
            # a Python serving repo 2,070 -> 2,070, 1,526 -> 1,457, 2,213 -> 2,180, the
            # very bundles that then hit ASVS_BUNDLE_MAX_BATCHES. Split the
            # files (in rank order) into chunks whose digest fits, select from
            # each with the same prompt, and keep the union. A chunk whose
            # selection fails keeps all its files. ASVS_BUNDLE_SELECT_CHUNK_CHARS
            # (default 150000) is the digest size per chunk.
            _primary_all = list(_primary)
            try:
                _chunk_chars = int(os.environ.get("ASVS_BUNDLE_SELECT_CHUNK_CHARS") or 150000)
            except ValueError:
                _chunk_chars = 150000
            # A FILE BUDGET FOR THE SELECTOR. "When unsure, INCLUDE it" kept
            # 875 of 1,345 and 1,206 of 1,345 files on vLLM (run 2026-12-08),
            # and the batch cap then cut 450-1,040 files in discover's order --
            # not the selector's. So tell the selector how many files the
            # bundle can actually read (ASVS_BUNDLE_MAX_BATCHES batches of
            # this budget, at the domain's mean file size), ask for the most
            # important first, and if it still names more, keep its first
            # ones. The cut then falls where the selector, who read the
            # requirements, puts it. ASVS_BUNDLE_SELECT_FIT=false turns it off.
            try:
                _max_b_sel = int(os.environ.get("ASVS_BUNDLE_MAX_BATCHES") or 60)
            except ValueError:
                _max_b_sel = 60
            _sel_fit = str(os.environ.get("ASVS_BUNDLE_SELECT_FIT", "true")).strip().lower() \
                not in ("0", "false", "no", "off")
            _file_cap = 0
            if _sel_fit and _max_b_sel > 0 and _primary_all:
                # chars/3 approximates tokens for code well enough to size a
                # cap; the batcher below still counts every file properly.
                _mean_tok = max(1.0, sum(len(relevant_files.get(_p) or "") + 40
                                         for _p in _primary_all) / 3.0 / len(_primary_all))
                _fit_n = int(_max_b_sel * opus_content_budget * 0.85 / _mean_tok)
                if _fit_n < len(_primary_all):
                    _file_cap = max(SELECT_MIN, _fit_n)
                    print(f"[bundle {bundle_label}] file selection: about {_fit_n} of "
                          f"{len(_primary_all)} file(s) fit {_max_b_sel} HEAVY batches; "
                          f"asking for at most {_file_cap}, most important first", flush=True)
            try:
                _chunk_files = int(os.environ.get("ASVS_BUNDLE_SELECT_CHUNK_FILES") or 400)
            except ValueError:
                _chunk_files = 400
            _chunks = [_primary_all]
            _sel_mode0 = (os.environ.get("ASVS_BUNDLE_SELECT_SCOPE") or "digest").strip().lower()
            if _sel_mode0 != "inventory":
                # The prompt also carries the inventory when it is under 60k
                # chars, and the whole scope must stay under 200k or the
                # prompt falls back to bare paths; chunk to fit beside it.
                _inv_len = len(code_inventory) if code_inventory and len(code_inventory) <= 60000 else 0
                _fit = max(20000, min(_chunk_chars, 195000 - _inv_len))
                _dlen = len(_selection_digest(_primary_all))
                # Also chunk on file count: past a few hundred numbered files
                # the selector stops discriminating and keeps nearly all.
                if _dlen + _inv_len > 200000 or (_chunk_files > 0 and len(_primary_all) > _chunk_files):
                    _n_chunks = max(-(-_dlen // _fit) if _dlen + _inv_len > 200000 else 1,
                                    -(-len(_primary_all) // _chunk_files) if _chunk_files > 0 else 1)
                    _per = -(-len(_primary_all) // _n_chunks)
                    _chunks = [_primary_all[_i:_i + _per]
                               for _i in range(0, len(_primary_all), _per)]
                    print(f"[bundle {bundle_label}] file selection: digest of "
                          f"{len(_primary_all)} file(s) is {_dlen:,} chars; selecting in "
                          f"{len(_chunks)} chunk(s) of up to {_per}", flush=True)
            _chosen_all, _want_n, _chunks_failed = [], 0, 0
            for _ci, _primary in enumerate(_chunks, 1):
                _k = (max(SELECT_MIN, -(-_file_cap * len(_primary) // len(_primary_all)))
                      if _file_cap else 0)
                try:
                    # ASVS_BUNDLE_SELECT_SCOPE: digest (default) = one line per file,
                    # built in code, plus the LIGHT inventory only when it fits whole;
                    # inventory = the old prompt (inventory cut at 60,000 characters,
                    # then bare numbered paths).
                    _sel_mode = (os.environ.get("ASVS_BUNDLE_SELECT_SCOPE") or "digest").strip().lower()
                    if _sel_mode == "inventory":
                        _sel_scope = ("## Files in scope, with what the pre-analysis found in them\n"
                                      + code_inventory[:60000]
                                      + "\n\n## All file paths in scope, numbered\n"
                                      + "\n".join(f"{_i}. {_p}" for _i, _p in enumerate(_primary, 1)))
                    else:
                        _sel_scope = ""
                        if code_inventory and len(code_inventory) <= 60000:
                            _sel_scope = ("## What the pre-analysis found in these files\n"
                                          + code_inventory + "\n\n")
                        _sel_scope += (
                            "## All files in scope, numbered, by directory\n"
                            "Each line: line count; what the file declares; and which kinds of "
                            "security-relevant code it contains (found by pattern matching, so "
                            "a missing kind is weak evidence, a present one is a lead).\n\n"
                            + _selection_digest(_primary))
                        if len(_sel_scope) > 200000:
                            # A domain of thousands of files: keep the prompt inside
                            # MEDIUM's window with the old bare numbered paths.
                            _sel_scope = ("## All file paths in scope, numbered\n"
                                          + "\n".join(f"{_i}. {_p}" for _i, _p in enumerate(_primary, 1)))
                            print(f"[bundle {bundle_label}] file selection: digest too long for "
                                  f"{len(_primary)} file(s); using paths only", flush=True)
                        else:
                            print(f"[bundle {bundle_label}] file selection sees a one-line digest of "
                                  f"all {len(_primary)} file(s) ({len(_sel_scope):,} chars)", flush=True)
                    # Same idea as the HEAVY layout: the inventory and path list are
                    # the same for every bundle of the domain, so they lead.
                    if _layout == "shared":
                        _sel_head = ("You are choosing which source files an auditor must READ to "
                                     "verify a few specific ASVS requirements in one codebase. The "
                                     "requirements are listed after the files.\n\n"
                                     + _sel_scope + "\n\n" + _sel_reqs)
                    else:
                        _sel_head = ("You are choosing which source files an auditor must READ to "
                                     "verify a few specific ASVS requirements in one codebase.\n\n"
                                     + _sel_reqs + "\n\n" + _sel_scope)
                    _sel_prompt = (
                        _sel_head
                        + "\n\n## Instructions\n"
                        "Return every file whose CODE must be read to judge these specific "
                        "requirements: where the control is implemented, where the data it "
                        "guards enters or leaves, and the callers or writers that could "
                        "bypass it. Leave out files that merely exist in the same area, and "
                        "files whose names and contents show nothing these requirements "
                        "concern (data classes, or templates when the requirements are about "
                        "cryptography, say).\n"
                        "When unsure about a file, INCLUDE it: missing the file that holds "
                        "the defect is far worse than reading one file too many.\n"
                        + (f"The auditor can read at most {_k} of these {len(_primary)} files. "
                           f"Name at most {_k}, MOST IMPORTANT FIRST: anything past "
                           f"{_k} will not be read.\n" if _k else "")
                        +
                        "Answer with the NUMBERS of the files in the numbered list, not "
                        "their paths. Return ONLY JSON:\n"
                        '{"files": [3, 17, 42]}'
                    )
                    # NUMBERS, NOT PATHS. Asked for paths, the model wrote each one
                    # out in full: on a 1,000-file Java project, with ~100-char
                    # Java paths and "when unsure, INCLUDE it", a big domain's answer
                    # ran 41,909 characters and hit max_tokens=16000 before the JSON
                    # closed. The retry is identical (thinking was already off), so
                    # it was cut off again, and the bundle read every file. A number
                    # is 2-4 characters, so even "all 400 files" fits. A reply that
                    # names paths anyway is still accepted.
                    # Retry once. On 2026-10-04 three bundles lost their selection to
                    # the gateway answering "Unauthorized" mid-run and fell back to the
                    # full file set: safe for recall, but bundle 3.3.3 then ran 21
                    # HEAVY batches where its neighbours ran 4. A transient failure
                    # should not cost an hour of GPU time.
                    _sel_attempts = max(1, int(os.environ.get("ASVS_BUNDLE_SELECT_ATTEMPTS", "2")))
                    # Reasoning for ATTEMPT 1. "tier" (the default) keeps MEDIUM's
                    # setting, since selection is judgment. Any other value
                    # (none|low|medium|high) overrides it. "none" suits a MEDIUM model
                    # that reliably spends its whole budget thinking on this prompt
                    # (gemma4-26b): attempt 1 then does what attempt 2 would have, and
                    # each bundle stops paying for a thinking pass that cannot answer.
                    _sel_reasoning = (os.environ.get("ASVS_BUNDLE_SELECT_REASONING") or "tier").strip().lower()

                    def _sel_tier_for(attempt):
                        if attempt == 1 and _sel_reasoning != "tier":
                            return tier("MEDIUM", reasoning_effort=_sel_reasoning)
                        if attempt > 1 and (MEDIUM.get("params") or {}).get("reasoning_effort"):
                            return tier("MEDIUM", reasoning_effort="none")
                        return MEDIUM
                    _want, _sel_err = [], None
                    for _attempt in range(1, _sel_attempts + 1):
                        # ATTEMPT 2+ TURNS THINKING OFF. On a prompt this size --
                        # the whole code inventory, every path in scope, and the
                        # requirement text -- gemma4-26b spends its entire
                        # max_tokens budget on reasoning and returns an EMPTY
                        # completion. That is the one documented failure mode for
                        # this model in this pipeline: asvs_discover hits it on the
                        # domain call and fixes it exactly this way ("thinking
                        # consumed the full budget on a large prompt; retrying once
                        # with thinking disabled").
                        #
                        # It is also what cost 42 of 60 bundles their selection on
                        # run 0cf3cf6: 43 "no usable answer" and ZERO JSON errors,
                        # so the replies were not malformed -- they were not there.
                        # A second identical attempt is no likelier to answer than
                        # the first, which is why the retry added in patch 30
                        # bought nothing. The retry only earns its 10 seconds if it
                        # changes something.
                        _sel_tier = _sel_tier_for(_attempt)
                        # With thinking off, the answer is a list of numbers: a
                        # few tokens a file. Cap the output to what listing EVERY
                        # file could take, so a model stuck repeating itself
                        # (41,909 characters for a
                        # 66-file list) stops at ~2k tokens, not the tier's 16k.
                        _sel_params = dict(_sel_tier["params"])
                        if not _sel_params.get("reasoning_effort"):
                            _sel_cap = max(2048, 8 * len(_primary) + 256)
                            if not _sel_params.get("max_tokens") or _sel_params["max_tokens"] > _sel_cap:
                                _sel_params["max_tokens"] = _sel_cap
                        # A SELECTION ANSWER IS KEPT WITH THE ANALYSIS CACHE.
                        # The HEAVY cache is keyed by a batch's files, and the
                        # files follow from this answer; asked again, the model
                        # answers a little differently, the batches come out
                        # different, and a rerun with ASVS_KEEP_ANALYSIS_CACHE
                        # on reused almost nothing. The same question now gets
                        # the same answer for as long as that cache is kept.
                        # Keyed on the files and requirements shown, not on
                        # the "at most N" line: N moves by a few with the
                        # length of the rest of the prompt, and an answer
                        # over N is cut to N below either way.
                        _sel_ck = "filesel-" + hashlib.sha256(
                            (_sel_tier["model"] + "\x00" + _sel_head).encode("utf-8", "replace")
                        ).hexdigest()[:24]
                        _sel_hit = None
                        if _attempt == 1:
                            try:
                                _sel_hit = analysis_cache_ns.get(_sel_ck)
                            except Exception:
                                _sel_hit = None
                        try:
                            if _sel_hit:
                                _sel_raw = _sel_hit
                                print(f"[bundle {bundle_label}] file selection"
                                      + (f" chunk {_ci}/{len(_chunks)}" if len(_chunks) > 1 else "")
                                      + ": answer from cache", flush=True)
                            else:
                                async with medium_semaphore:
                                    _sel_raw, _ = await call_llm(
                                        provider=_sel_tier["provider"], model=_sel_tier["model"],
                                        messages=[{"role": "user", "content": _sel_prompt}],
                                        parameters=_sel_params, timeout=_sel_tier["timeout"], **_stream_kw(_sel_tier))
                            _sel_err = None
                        except Exception as _e:
                            _sel_raw, _sel_err = None, _e
                        _want, _cause = _parse_selection(_sel_raw)
                        if _want and not _sel_hit:
                            try:
                                analysis_cache_ns.set(_sel_ck, _sel_raw)
                            except Exception:
                                pass
                        if not _want and _sel_raw and _cut_off(_sel_raw):
                            # What the cut-off answer actually was. Request bodies
                            # are not logged anywhere else, so this is the only
                            # record: a loop shows few distinct entries repeated
                            # many times; made-up files show many entries that
                            # are not in scope.
                            _txt = str(_sel_raw)
                            _ents = [s or n for s, n in re.findall(
                                r'"([^"\n]+)"|(?<![\w.])(\d+)(?![\w.])',
                                _txt[max(0, _txt.find("[")):])]
                            _cnt = {}
                            for _e in _ents:
                                _cnt[_e] = _cnt.get(_e, 0) + 1
                            _scope = set(_primary)
                            _named_scope = sum(1 for _e in _cnt
                                               if _e in _scope or (_e.isdigit() and 1 <= int(_e) <= len(_primary))
                                               or any(_p.endswith("/" + _e) for _p in _scope))
                            _top = sorted(_cnt.items(), key=lambda kv: -kv[1])[:3]
                            print(f"[bundle {bundle_label}]   cut-off answer: {len(_txt):,} chars, "
                                  f"{len(_ents)} entries, {len(_cnt)} distinct, {_named_scope} of "
                                  f"those in scope ({len(_primary)} files listed); most repeated: "
                                  + ", ".join(f"{k} x{v}" for k, v in _top), flush=True)
                            print(f"[bundle {bundle_label}]   reply tail: "
                                  f"{' '.join(_txt[-300:].split())}", flush=True)
                            _looped = _salvage_loop(_sel_raw)
                            if _looped:
                                _want = _looped
                                print(f"[bundle {bundle_label}] file selection: the answer repeated "
                                      f"itself until it was cut off; using the {len(_looped)} "
                                      f"distinct file(s) it named", flush=True)
                                break
                        if _want:
                            break
                        _why = (type(_sel_err).__name__ if _sel_err is not None
                                else _cause or "no usable answer")
                        print(f"[bundle {bundle_label}] file selection attempt {_attempt} "
                              f"failed ({_why})", flush=True)
                        if _sel_err is None and _sel_raw:
                            # The reply itself, which the old code never showed.
                            # Without it an empty completion, a parse failure and a
                            # path-shape mismatch are indistinguishable in the log.
                            _head = " ".join(str(_sel_raw)[:300].split())
                            print(f"[bundle {bundle_label}]   reply head: {_head}", flush=True)
                            if _cut_off(_sel_raw) and not (_sel_tier.get("params") or {}).get("reasoning_effort"):
                                print(f"[bundle {bundle_label}]   the answer was cut off at the "
                                      f"output limit ({len(str(_sel_raw)):,} chars); not retrying",
                                      flush=True)
                                break
                        if _attempt < _sel_attempts:
                            _next = ("with thinking disabled"
                                     if (_sel_tier.get("params") or {}).get("reasoning_effort")
                                     else "identically (thinking already off)")
                            # A rate limit means the model is full, and
                            # call_llm has already tried five times in ~20s.
                            # Ten more seconds lands in the same queue; and a
                            # lost selection costs the bundle every file.
                            _rl = _sel_err is not None and "ratelimit" in (
                                type(_sel_err).__name__ + str(_sel_err)).lower().replace(" ", "")
                            _pause = 60 if _rl else 10
                            print(f"[bundle {bundle_label}]   retrying in {_pause}s {_next}"
                                  + (" (rate limited)" if _rl else ""), flush=True)
                            await asyncio.sleep(_pause)
                    if _sel_err is not None and not _want:
                        raise _sel_err
                    # Numbers (1-based, as listed) back to paths; a number out
                    # of range is reported with the unmatched paths.
                    _bad_nums = []
                    _named = []
                    for _w in _want:
                        _n = _w if isinstance(_w, int) else (
                            int(_w.strip()) if isinstance(_w, str) and _w.strip().isdigit() else None)
                        if _n is None:
                            _named.append(_w)
                        elif 1 <= _n <= len(_primary):
                            _named.append(_primary[_n - 1])
                        else:
                            _bad_nums.append(str(_n))
                    _chosen, _unmatched = _resolve_paths(_named, _primary)
                    _unmatched += [f"#{_n}" for _n in _bad_nums]
                    if _k and len(_chosen) > _k:
                        print(f"[bundle {bundle_label}] file selection"
                              + (f" chunk {_ci}/{len(_chunks)}" if len(_chunks) > 1 else "")
                              + f" named {len(_chosen)} file(s), over its {_k}; keeping the "
                              f"first {_k} as answered", flush=True)
                        _chosen = _chosen[:_k]
                    if _unmatched:
                        print(f"[bundle {bundle_label}] file selection: {len(_unmatched)} of "
                              f"{len(_want)} named path(s) are not in scope and were "
                              f"ignored (first 3: {_unmatched[:3]})", flush=True)
                    _chosen_all += [p for p in _chosen if p not in _chosen_all]
                    for _pi, _pp in enumerate(_chosen):
                        _sel_pos.setdefault(_pp, (_pi, _ci))
                    _want_n += len(_want)
                except Exception as _se:
                    _chunks_failed += 1
                    _chosen_all += [p for p in _primary if p not in _chosen_all]
                    print(f"[bundle {bundle_label}] file selection"
                          + (f" chunk {_ci}/{len(_chunks)}" if len(_chunks) > 1 else "")
                          + f" failed ({type(_se).__name__}); keeping its "
                          f"{len(_primary)} file(s)", flush=True)
            _primary = _primary_all
            _chosen, _want = _chosen_all, [None] * max(_want_n, len(_chosen_all))
            if _chunks_failed == len(_chunks):
                print(f"[bundle {bundle_label}] file selection failed; using all "
                      f"{len(sorted_relevant)} file(s)", flush=True)
            else:
                if len(_chosen) >= SELECT_MIN:
                    _before = len(sorted_relevant)
                    _keep = set(_chosen) | set(supplemental_keys)
                    sorted_relevant = [p for p in sorted_relevant if p in _keep]
                    print(f"[bundle {bundle_label}] file selection: {_before} -> "
                          f"{len(sorted_relevant)} file(s) for {len(asvs_sections)} section(s) "
                          + (f"(the code map is redrawn for them; it still names all {_before})"
                             if _static_inv else f"(inventory still covers all {_before})"),
                          flush=True)
                else:
                    print(f"[bundle {bundle_label}] file selection matched "
                          f"{len(_chosen)} of {len(_want)} named file(s) (min "
                          f"{SELECT_MIN}); using all {len(sorted_relevant)}", flush=True)

        # THE MAP FOLLOWS THE SELECTION. Before selection the code map named
        # every file; now it describes the files this bundle reads in as much
        # detail as its budget allows, and gives the rest a line each. It
        # stays within the size fixed above, so the budgets still hold.
        if _static_inv:
            # Most important first, as the selector answered: its first pick
            # in each chunk, then its second, and so on. The batches keep
            # discover's order; only the map is ordered this way.
            _sel_now = sorted(sorted_relevant, key=lambda _p: _sel_pos.get(_p, (10 ** 6, 0)))
            _sel_set = set(_sel_now)
            _sec, _tok, _map_stats = _static_map_section(
                _sel_now, [p for p in _focus_all if p not in _sel_set], _map_tokens,
                lambda _p: _digest_memo.get(_p) or _file_digest(_p, relevant_files.get(_p, "")))
            inventory_section = _sec + inventory_section[len(_inv_map_part):]
            inventory_tokens = est_tokens(inventory_section, HEAVY["provider"], HEAVY["model"])
            print(f"[bundle {bundle_label}] code map in the prompt: {_map_stats.get('full', 0)} "
                  f"file(s) with signatures and callers, {_map_stats.get('names', 0)} by name, "
                  f"{_map_stats.get('lines', 0)} more by one line"
                  + (f", {_map_stats['unlisted']} not listed" if _map_stats.get("unlisted") else "")
                  + " "
                  f"({inventory_tokens:,} tokens with the path list)", flush=True)

        # =============================================================
        # WHAT EACH HEAVY CALL READS: whole files, the selected parts of
        # large files, and very large files in consecutive parts
        # =============================================================
        _hp, _hm = HEAVY["provider"], HEAVY["model"]
        _unit_path = {}            # batch key -> the file it comes from
        _unit_ranges = {}          # batch key -> [(first, last)] lines shown, None = all
        _units = []                # {"key", "path", "entry", "tokens", "kind", "body"}
        for path in sorted_relevant:
            content = relevant_files[path]
            entry = f"\n### File: `{path}`\n```\n{content}\n```\n"
            _units.append({"key": path, "path": path, "entry": entry, "kind": "whole",
                           "body": content, "tokens": est_tokens(entry, _hp, _hm)})

        # THE PARTS OF A LARGE FILE THAT MATTER. File selection picks files;
        # in a large repository the files it picks are themselves large, and
        # six requirements concern a small share of each. On a 17k-file gateway
        # (2026-12-15) a bundle read ~186 selected files in 34-57 HEAVY calls
        # -- key_management_endpoints.py alone is 9,700 lines -- and 58
        # bundles at that rate is well over a day.
        #
        # When a bundle would need more than ASVS_BUNDLE_SLICE_OVER_BATCHES
        # (default 20) batches, each file of ASVS_BUNDLE_SLICE_MIN_TOKENS
        # (3,000) or more is cut into parts at its function and class
        # boundaries, MEDIUM is shown the parts by signature and picks the
        # ones these requirements need, and the file goes to HEAVY as those
        # parts under their real line numbers, with a line naming what was
        # left out at each gap. Short functions in the same file that a kept
        # part calls come along. A file with no part picked is shown by its
        # declarations alone. Smaller bundles are read whole, as before.
        #
        # Recall first, as with file selection: a failed or empty answer
        # keeps the files whole, and nothing is ever reported absent -- the
        # model is told what was left out and to answer INCONCLUSIVE.
        #   ASVS_BUNDLE_SLICE = auto (default) | always | off
        _slice_mode = (os.environ.get("ASVS_BUNDLE_SLICE") or "auto").strip().lower()

        def _int_env(name, default):
            try:
                return int(os.environ.get(name) or default)
            except ValueError:
                return default
        _slice_over = _int_env("ASVS_BUNDLE_SLICE_OVER_BATCHES", 20)
        _slice_min = _int_env("ASVS_BUNDLE_SLICE_MIN_TOKENS", 3000)
        _slice_chunk = _int_env("ASVS_BUNDLE_SLICE_CHUNK_CHARS", 120000)
        _tok_whole = sum(u["tokens"] for u in _units)
        _est_batches = -(-_tok_whole // max(1, int(opus_content_budget * 0.85)))
        _do_slice = (_slice_mode in ("always", "on", "true", "1")
                     or (_slice_mode == "auto" and _est_batches > _slice_over))
        if _do_slice:
            _cmx = _code_map()
            _cands = []            # (unit index, parts)
            for _ui, _u in enumerate(_units):
                if _u["path"] in supplemental_keys or _u["tokens"] < _slice_min:
                    continue
                _pts = _cm_parts(_cmx, _u["path"], _u["body"])
                if len(_pts) >= 4:
                    _cands.append((_ui, _pts))
            # One call per ~ASVS_BUNDLE_SLICE_CHUNK_CHARS of listing; a file's
            # parts stay together unless the file alone is longer than that.
            _sl_chunks, _cur, _cur_len = [], [], 0
            for _ui, _pts in _cands:
                _u = _units[_ui]
                _lst = _cm_listing(_u["path"], _u["body"], _pts, _DIGEST_RX)
                if _cur and _cur_len + len(_lst) > _slice_chunk:
                    _sl_chunks.append(_cur)
                    _cur, _cur_len = [], 0
                _cur.append((_ui, _pts))
                _cur_len += len(_lst)
            if _cur:
                _sl_chunks.append(_cur)
            _sl_reqs = ("## Requirements under audit\n"
                        + "\n\n".join(asvs_descriptions.get(sid, sid) for sid in asvs_sections))
            _sl_reasoning = (os.environ.get("ASVS_BUNDLE_SELECT_REASONING") or "tier").strip().lower()

            def _parse_part_picks(raw, n_items):
                """Part numbers from a part-selection answer: numbers and
                "a-b" ranges after "parts". An answer cut off at the output
                limit keeps what it named before the cut: its list ran in
                order, so what is there is good, as with file selection.
                Returns (set of numbers in 1..n_items, cause when empty, the
                last number read when the answer was cut off, else None)."""
                if not raw:
                    return set(), "empty reply", None
                txt = str(raw)
                k = txt.find('"parts"')
                if k < 0:
                    k = txt.find("parts")
                if k < 0:
                    return set(), "no parts list in reply", None
                body = txt[k:]
                b0 = body.find("[")
                if b0 < 0:
                    return set(), "no parts list in reply", None
                body = body[b0 + 1:]
                b1 = body.find("]")
                cut = b1 < 0
                if not cut:
                    body = body[:b1]
                nums = set()
                for m in re.finditer(r"(\d+)\s*(?:-|\u2013|\.\.)\s*(\d+)|(\d+)", body):
                    if m.group(3):
                        nums.add(int(m.group(3)))
                    else:
                        a, b = int(m.group(1)), int(m.group(2))
                        if a <= b and b - a <= n_items:
                            nums.update(range(a, b + 1))
                cut_at = None
                if cut and nums:
                    # the last number may itself be cut short ("12" of "128")
                    tail = re.search(r"(\d+)\s*$", body)
                    if tail:
                        nums.discard(int(tail.group(1)))
                    cut_at = max(nums) if nums else None
                nums = {n for n in nums if 1 <= n <= n_items}
                return nums, ("" if nums else "no part numbers in range"), cut_at

            async def _slice_chunk_pick(ci, chunk):
                """{unit index: set of kept part indexes}, or None when the
                answer could not be used (those files are then read whole)."""
                _blocks, _first, _span = [], 1, {}
                for _ui, _pts in chunk:
                    _u = _units[_ui]
                    _blocks.append(_cm_listing(_u["path"], _u["body"], _pts, _DIGEST_RX, _first))
                    _span[_ui] = (_first, len(_pts))
                    _first += len(_pts)
                _n_items = _first - 1
                _prompt = (
                    "You are choosing which PARTS of some large source files an auditor must "
                    "READ to verify a few specific ASVS requirements in one codebase. The "
                    "files were already chosen as relevant; most of each file is not. The "
                    "requirements are listed after the parts.\n\n"
                    "## Files and their parts, numbered\n"
                    "Each line: the part's lines; what it declares (name, parameters, return "
                    "type, and a route in brackets when it is one); its description when it "
                    "has one; and the kinds of security-relevant code found in it by pattern "
                    "matching (a missing kind is weak evidence, a present one is a lead).\n\n"
                    + "\n\n".join(_blocks) + "\n\n" + _sl_reqs
                    + "\n\n## Instructions\n"
                    "Return the NUMBERS of the parts whose code must be read to judge these "
                    "specific requirements: where the control is implemented, where the data "
                    "it guards enters or leaves, and the callers that could bypass it. Leave "
                    "out parts that plainly concern something else. A file may have no "
                    "relevant part at all.\n"
                    "When unsure about a part, INCLUDE it: missing the part that holds the "
                    "defect is far worse than reading one part too many.\n"
                    "Return ONLY JSON:\n"
                    '{"parts": [3, 17, "40-52", 88]}\n'
                    "A run of neighbouring parts may be written as a range in quotes, "
                    '"40-52"; use one for any run of three or more.')
                _ck = "partsel-" + hashlib.sha256(
                    (MEDIUM["model"] + "\x00" + _prompt).encode("utf-8", "replace")).hexdigest()[:24]
                try:
                    _raw = analysis_cache_ns.get(_ck)
                except Exception:
                    _raw = None
                _from_cache = bool(_raw)
                _picks = []
                for _attempt in (1, 2):
                    if not _raw:
                        if _attempt == 1 and _sl_reasoning != "tier":
                            _t = tier("MEDIUM", reasoning_effort=_sl_reasoning)
                        elif _attempt == 2:
                            _t = tier("MEDIUM", reasoning_effort="none")
                        else:
                            _t = MEDIUM
                        _p = dict(_t["params"])
                        if not _p.get("reasoning_effort"):
                            # Room for every part named one by one, with
                            # some formatting: gemma lays a list out one
                            # number to a line (one run, 2026-12-17: 8k chars
                            # cut off at 5,480 tokens).
                            _cap = max(3072, 12 * _n_items + 512)
                            if not _p.get("max_tokens") or _p["max_tokens"] > _cap:
                                _p["max_tokens"] = _cap
                        try:
                            async with medium_semaphore:
                                _raw, _ = await call_llm(
                                    provider=_t["provider"], model=_t["model"],
                                    messages=[{"role": "user", "content": _prompt}],
                                    parameters=_p, timeout=_t["timeout"], **_stream_kw(_t))
                        except Exception as _e:
                            print(f"[bundle {bundle_label}] part selection {ci}/{len(_sl_chunks)} "
                                  f"attempt {_attempt} failed ({type(_e).__name__})", flush=True)
                            _raw = None
                            if _attempt == 1 and "ratelimit" in (
                                    type(_e).__name__ + str(_e)).lower().replace(" ", ""):
                                await asyncio.sleep(60)     # the model is full: give it room
                    _nums, _cause, _cut_at = _parse_part_picks(_raw, _n_items)
                    # An answer naming almost nothing is not trusted: under
                    # 1 part in 100, the files are read whole instead.
                    if _nums and len(_nums) < max(2, _n_items // 100):
                        _cause = f"only {len(_nums)} of {_n_items} parts named"
                        _nums = set()
                    if _nums:
                        if not _from_cache:
                            try:
                                analysis_cache_ns.set(_ck, _raw)
                            except Exception:
                                pass
                        # A cut-off answer is read in order: files listed
                        # wholly before the cut keep their picks; the file
                        # the cut fell in, and every file after it, was
                        # never answered for and is read whole (None).
                        _out, _whole = {}, 0
                        for _ui, (_f, _n) in _span.items():
                            if _cut_at is not None and _f + _n - 1 >= _cut_at:
                                _out[_ui] = None
                                _whole += 1
                            else:
                                _out[_ui] = {n - _f for n in _nums if _f <= n < _f + _n}
                        if _cut_at is not None:
                            print(f"[bundle {bundle_label}] part selection {ci}/{len(_sl_chunks)}: "
                                  f"answer cut off at part {_cut_at} of {_n_items}; using its "
                                  f"picks for {len(_span) - _whole} file(s), {_whole} read whole",
                                  flush=True)
                        return _out
                    if _raw:
                        print(f"[bundle {bundle_label}] part selection {ci}/{len(_sl_chunks)} "
                              f"attempt {_attempt}: no usable answer ({_cause or 'no numbers in range'}); "
                              f"reply head: {' '.join(str(_raw)[:200].split())}", flush=True)
                    _raw, _from_cache = None, False
                return None

            _sl_results = await asyncio.gather(*[
                _slice_chunk_pick(_ci, _ch) for _ci, _ch in enumerate(_sl_chunks, 1)],
                return_exceptions=True)
            for _ci, _r in enumerate(_sl_results):
                if isinstance(_r, BaseException):
                    print(f"[bundle {bundle_label}] part selection {_ci + 1}/{len(_sl_chunks)} "
                          f"failed ({type(_r).__name__}: {str(_r)[:160]}); its files are read "
                          f"whole", flush=True)
                    _sl_results[_ci] = None
            _n_sliced = _n_cards = _n_kept = _n_added = _n_listed = _n_failed = 0
            for _ch, _res in zip(_sl_chunks, _sl_results):
                for _ui, _pts in _ch:
                    _n_listed += len(_pts)
                    if _res is None or (_ui in _res and _res[_ui] is None):
                        _n_failed += 1
                        continue
                    _u = _units[_ui]
                    _picked = _res.get(_ui) or set()
                    _total_lines = _u["body"].count("\n") + 1
                    if not _picked:
                        _card = _cm_card(_cmx, _u["path"], "full", max_syms=80)
                        _entry = (f"\n### File: `{_u['path']}` (declarations only; "
                                  f"{_total_lines:,} lines)\n"
                                  "No part of this file was selected for these requirements, so "
                                  "only its declarations are shown. The file is in scope: if a "
                                  "verdict depends on one of them, say INCONCLUSIVE and name it; "
                                  "do not report it as missing.\n```\n" + _card + "\n```\n")
                        _kind, _body = "card", _card
                    else:
                        # Short module-level stretches (imports, constants,
                        # router set-up) travel with whatever is kept.
                        _keep = set(_picked) | {i for i, p in enumerate(_pts)
                                                if p["kind"] == "module"
                                                and p["end"] - p["start"] + 1 <= 60}
                        _keep, _add = _cm_expand(_cmx, _u["path"], _pts, _keep)
                        _body = _cm_slice(_u["body"], _pts, _keep)
                        _shown = [(_pts[i]["start"], _pts[i]["end"]) for i in sorted(_keep)]
                        _entry = (f"\n### File: `{_u['path']}` (selected parts; "
                                  f"{_total_lines:,} lines in full)\n"
                                  "Only the parts of this file selected for these requirements "
                                  "are shown, each under a `# [lines a-b]` marker giving its real "
                                  "line numbers. A `# [lines a-b not shown: ...]` line names what "
                                  "was left out there. Those parts exist and are in scope: if a "
                                  "verdict depends on one, say INCONCLUSIVE and name it; do not "
                                  "report it as missing.\n```\n" + _body + "\n```\n")
                        _kind = "sliced"
                    _tk = est_tokens(_entry, _hp, _hm)
                    if _tk < _u["tokens"] * 0.85:
                        if _kind == "card":
                            _n_cards += 1
                        else:
                            _n_sliced += 1
                            _n_kept += len(_picked)
                            _n_added += _add
                        _u.update({"entry": _entry, "tokens": _tk, "kind": _kind, "body": _body,
                                   "ranges": [(0, 0)] if _kind == "card" else _shown})
            _tok_now = sum(u["tokens"] for u in _units)
            print(f"[bundle {bundle_label}] parts: about {_est_batches} batches of whole files, so "
                  f"{len(_cands)} large file(s) were listed as {_n_listed:,} part(s) in "
                  f"{len(_sl_chunks)} call(s); {_n_sliced} file(s) cut to {_n_kept:,} selected "
                  f"part(s) (+{_n_added} short function(s) they call), {_n_cards} shown by "
                  f"declarations only"
                  + (f", {_n_failed} kept whole after a failed selection" if _n_failed else "")
                  + f"; {_tok_whole:,} -> {_tok_now:,} tokens of code", flush=True)

        # A FILE TOO LARGE FOR ONE CALL IS READ IN PARTS, NOT CUT OFF. A file
        # bigger than the prompt can hold used to be sent alone, then without
        # the inventory, then truncated: on a 17k-file gateway 2026-12-15,
        # key_management_endpoints.py was "truncated to fit; the rest was NOT
        # analysed" in seven bundles, and proxy_server.py (1 MB) would lose
        # three quarters. Such a file is now split into consecutive ranges at
        # its declaration boundaries, each sized like an ordinary batch and
        # each carrying the file's outline, so every line is read by some
        # call. Truncation remains only for a single declaration that cannot
        # fit on its own.
        _prefix_tokens = est_tokens(analysis_system_prompt + "\n\n" + inventory_section, _hp, _hm)
        _alone_max = HEAVY_PROMPT_CEILING - _prefix_tokens - user_template_tokens - 800
        _split_units, _n_split = [], 0
        for _u in _units:
            if _u["tokens"] <= max(opus_content_budget, _alone_max) or _u["kind"] == "card":
                _split_units.append(_u)
                continue
            _body = _u["body"]
            _total_lines = _body.count("\n") + 1
            if _u["kind"] == "sliced":
                _cuts = [i + 1 for i, l in enumerate(_body.split("\n")) if l.startswith("# [lines ")]
                _what = "The selected parts of this file are"
            else:
                _cuts = [p["start"] for p in _cm_parts(_code_map(), _u["path"], _body)]
                _what = "This file is"
            _outline = _cm_clip(_cm_card(_code_map(), _u["path"], "names"), 1500).lstrip("# ")
            _head_tokens = est_tokens(_outline, _hp, _hm) + 220
            _density = _u["tokens"] / max(1, len(_u["entry"]))
            _room = max(2000, int(opus_content_budget * 0.95) - _head_tokens)

            def _fits(t, _density=_density, _room=_room):
                # Characters decide the clear cases; near the edge, count.
                _guess = len(t) * _density
                if _guess <= _room * 0.85:
                    return True
                if _guess >= _room * 1.15:
                    return False
                return est_tokens(t, _hp, _hm) <= _room
            _ranges = _cm_split(_body, _cuts, _fits)
            _blines = _body.split("\n")
            for _k, (_a, _b) in enumerate(_ranges, 1):
                _key = f"{_u['path']} [part {_k}/{len(_ranges)}]"
                _where = (f"lines {_a}-{_b} of {_total_lines:,}" if _u["kind"] == "whole"
                          else f"piece {_k} of {len(_ranges)}")
                _entry = (f"\n### File: `{_u['path']}` (part {_k} of {len(_ranges)}: {_where})\n"
                          f"{_what} too large for one pass, so the file is read in "
                          f"{len(_ranges)} consecutive parts; the others are audited in "
                          "separate passes. Do not report what is outside this part as "
                          "missing. Declarations in the whole file:\n"
                          + _outline + "\n```\n"
                          + (f"# [lines {_a}-{_b}]\n" if _u["kind"] == "whole" else "")
                          + "\n".join(_blines[_a - 1:_b]) + "\n```\n")
                _split_units.append({"key": _key, "path": _u["path"], "entry": _entry,
                                     "kind": "part", "body": "", "of": _u["kind"],
                                     "ranges": ([(_a, _b)] if _u["kind"] == "whole"
                                                else _u.get("ranges")),
                                     "tokens": est_tokens(_entry, _hp, _hm)})
            _n_split += 1
            print(f"[bundle {bundle_label}] {_u['path']}: {_u['tokens']:,} tokens is more than "
                  f"one call can hold ({max(opus_content_budget, _alone_max):,}); read in "
                  f"{len(_ranges)} parts", flush=True)
        _units = _split_units
        for _u in _units:
            _unit_path[_u["key"]] = _u["path"]
            _unit_ranges[_u["key"]] = _u.get("ranges")

        # WHAT THE FILES OF A BATCH CALL ELSEWHERE (see _heavy_send).
        #   ASVS_HEAVY_CALLED_CODE = auto (default: on when the code map is
        #   the inventory or files were cut to parts) | true | false
        #   ASVS_HEAVY_CALLED_CODE_TOKENS = most tokens per batch (4000)
        _called_mode = (os.environ.get("ASVS_HEAVY_CALLED_CODE") or "auto").strip().lower()
        _called_on = (_called_mode in ("true", "on", "1", "always")
                      or (_called_mode == "auto" and (_static_inv or _do_slice)))
        _called_max = _int_env("ASVS_HEAVY_CALLED_CODE_TOKENS", 4000)
        _called_memo = {}

        def _called_block(keys, budget_tokens):
            _paths = list(dict.fromkeys(_unit_path.get(k, k) for k in keys))
            _mk = (tuple(keys), int(budget_tokens) // 500)
            # A file shown in part calls out only from the lines shown, and
            # only a file shown whole needs none of its own code repeated.
            _rg, _whole = {}, set()
            for k in keys:
                _r = _unit_ranges.get(k)
                if _r is None:
                    _whole.add(_unit_path.get(k, k))
                else:
                    _rg.setdefault(_unit_path.get(k, k), []).extend(_r)
            if _mk not in _called_memo:
                _txt = ""
                if budget_tokens >= 600:
                    try:
                        _body, _shown, _all = _cm_called(
                            _code_map(), _paths, _whole, relevant_files,
                            int(budget_tokens * 2.8), ranges=_rg)
                    except Exception:
                        _body, _shown, _all = "", 0, 0
                    if _body:
                        _txt = ("\n## Code these files call, defined in other files (reference)\n\n"
                                "These declarations are NOT among the files above. They are here "
                                "so a call can be followed one step: a short function in full, a "
                                "long one by its signature. Use them to decide what the code "
                                "above does. Do not raise findings in them from here; if a "
                                "verdict depends on a body you cannot see, say INCONCLUSIVE and "
                                f"name the function. ({_shown} of {_all} shown.)\n\n"
                                + _body + "\n")
                _called_memo[_mk] = _txt
            return _called_memo[_mk]

        opus_batches = []
        current_batch = {}
        current_tokens = 0
        for _u in _units:
            path, entry, entry_tokens = _u["key"], _u["entry"], _u["tokens"]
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

        # A ceiling on HEAVY batches per bundle. On vllm-project/vllm
        # (2026-12-03), with every file assigned to some domain, one bundle
        # had 1,098 batches: about half a day of HEAVY time for six
        # requirements, and a report per section of up to 1.8 MB. Files are
        # in rank order (discover's order, then the file selection), so the
        # batches cut are the least relevant ones. ASVS_BUNDLE_MAX_BATCHES,
        # default 60; 0 means no ceiling.
        try:
            _max_b = int(os.environ.get("ASVS_BUNDLE_MAX_BATCHES") or 60)
        except ValueError:
            _max_b = 60
        if _max_b > 0 and len(opus_batches) > _max_b:
            _cut = opus_batches[_max_b:]
            _cut_files = [p for b in _cut for p in b]
            opus_batches = opus_batches[:_max_b]
            print(f"[bundle {bundle_label}] {len(opus_batches) + len(_cut)} HEAVY batches "
                  f"exceed ASVS_BUNDLE_MAX_BATCHES={_max_b}: auditing the first {_max_b}; "
                  f"{len(_cut_files)} lower-ranked file(s) not read for these sections "
                  f"(first 5: {_cut_files[:5]})", flush=True)
        print(f"[bundle {bundle_label}] Heavy: {len(opus_batches)} batch(es)", flush=True)
        _unit_kind = {_u["key"]: _u["kind"] for _u in _units}
        _all_batches = list(opus_batches)

        # Pre-load analysis cache namespace in one bulk call. Each
        # batch's cache lookup below becomes an in-memory dict read
        # instead of a sync CouchDB get that would block the agent
        # thread's loop. Writes stay per-batch so a stopped run
        # preserves its cache progress.
        try:
            analysis_cache_all = analysis_cache_ns.get_all() or {}
        except Exception as e:
            print(f"  WARN: analysis cache pre-load failed, falling back to per-key: {e}", flush=True)
            analysis_cache_all = None

        # Fingerprint the fully-assembled analysis prompt so cache keys change
        # when the prompt changes (severity rubric, guidance, or the injected
        # security-posture block). Without this, a clearCache=false re-run
        # replays stale output written under the OLD prompt and the edit
        # silently no-ops. Ref: issue #26.
        # The requirements tail is part of the key: under the shared layout
        # two bundles of a domain send the same system prompt, inventory and
        # (when nothing is selected) the same files, and differ only in it.
        _prompt_fingerprint = hashlib.sha256(
            (analysis_system_prompt + "\x00" + inventory_section
             + ("\x00" + _req_tail if _req_tail else "")).encode("utf-8")).hexdigest()[:8]

        # RESCANS. The key above covers the whole system prompt, and that
        # carries the security profile, triage guidance and discovery's own
        # wording -- all of which change after every triage -- so a rescan of
        # the same code reused nothing even with ASVS_KEEP_ANALYSIS_CACHE on.
        # And the cache namespace names the bundle's sections and every
        # namespace the run reads, including the per-commit guidance pack, so
        # a new commit or a different bundling started from empty.
        #
        # ASVS_ANALYSIS_CACHE_KEY=content (opt-in) keys a batch on what was
        # analysed: its files, the instructions, the requirements, the
        # inventory and a template version -- not on the profile or guidance
        # -- in one namespace per source. A rescan where few files changed
        # re-runs only the batches whose files changed. A cached batch was
        # analysed under the guidance of its own day; the relevance filter,
        # which always runs, applies today's.
        _cache_mode = (os.environ.get("ASVS_ANALYSIS_CACHE_KEY") or "prompt").strip().lower()
        if _cache_mode == "content":
            _stable = analysis_system_prompt
            for _part in _ctx_parts:
                if _part:
                    _stable = _stable.replace(_part, "")
            _prompt_fingerprint = "c1" + hashlib.sha256(
                ("content-v1\x00" + _layout + "\x00" + _stable + "\x00" + inventory_section
                 + "\x00" + (_req_tail or requirements_block)).encode("utf-8")).hexdigest()[:10]
            analysis_cache_ns = data_store.use_namespace(
                f"audit-cache:analysis:content:{namespaces[0] if namespaces else repo_name}")
            # One shared namespace per source: read it a key at a time
            # rather than loading every batch it has ever cached.
            analysis_cache_all = None
            print(f"[bundle {bundle_label}] analysis cache keyed by content "
                  f"(profile and guidance not in the key)", flush=True)
        # The key names WHAT was analyzed, not where it sat: the batch's own
        # paths and contents, plus the prompt and inventory above. It used to
        # be batch-{index}-{prompt}, so a run whose scoping produced different
        # files would replay another file set's analysis for "batch 3" -- the
        # reason every run had to wipe this cache (clearCache). Keyed by
        # content, a cached result is reused only for the same files under the
        # same prompt and inventory, wherever the batch lands, which makes
        # keeping the cache across runs safe (ASVS_KEEP_ANALYSIS_CACHE).

        if _called_on:
            # The called-code block is part of what a batch is shown.
            _prompt_fingerprint += "k1"
        if _ver_on:
            # What is cached is the answer after its findings were checked.
            _prompt_fingerprint += "v6"

        def _batch_hash(batch):
            h = hashlib.sha256()
            for _p, _e in sorted(batch.items()):
                h.update(_p.encode("utf-8")); h.update(b"\x00")
                h.update(_e.encode("utf-8")); h.update(b"\x01")
            return h.hexdigest()[:16]

        _heavy_out = {"calls": 0, "answer": 0, "reasoning": 0}

        async def analyze_batch(i, batch):
            cache_key = f"batch-{_batch_hash(batch)}-{_prompt_fingerprint}"
            if analysis_cache_all is not None:
                cached = analysis_cache_all.get(cache_key)
            else:
                cached = analysis_cache_ns.get(cache_key)
            if cached:
                print(f"[bundle {bundle_label}] Heavy batch {i+1}: cached", flush=True)
                return cached

            async with heavy_semaphore:
                entries_text = "".join(batch.values())
                # SHARED-FIRST ORDERING (harmonization plan 5b). The stable
                # text -- analysis system prompt + code inventory -- is the
                # same for every batch of this bundle; only the source files
                # vary. It used to be sent as
                #     system_prompt + user_template + FILES + inventory
                # so the inventory TRAILED the variable file text and no two
                # batches shared more than the system prompt. vLLM's automatic
                # prefix caching only reuses an identical LEADING token run,
                # so the inventory was re-prefilled on every self-hosted batch.
                #
                # Now passed as cache_prefix, which llm_service guarantees to
                # deliver: a cache_control block on providers that cache
                # (Bedrock/1P Claude, ~10% input cost on a hit), prepended to
                # the message on those that don't (llmao) -- where it leads
                # the prompt, so vLLM prefix-matches it across batches. Same
                # order audit already uses. The message carries ONLY the
                # variable part: llm_service's Claude path does not dedupe,
                # so inlining the prefix as well would send it twice.
                heavy_cache_prefix = analysis_system_prompt + "\n\n" + inventory_section
                user_content = user_template + entries_text + _req_tail

                # Count against the full assembled prompt: the prefix is still
                # sent (and billed in full) on a cache miss.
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
                print(f"[bundle {bundle_label}] Heavy batch {i+1}/{len(opus_batches)}: "
                      f"{msg_tokens} tokens, {len(batch)} files [{_which}]", flush=True)

                _hlog = f"[bundle {bundle_label}] Heavy"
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
                        resp, _thoughts = await call_llm(
                            provider=HEAVY["provider"], model=HEAVY["model"],
                            messages=[{"role": "user", "content": user}],
                            parameters=HEAVY["params"],
                            timeout=HEAVY["timeout"],
                            cache_prefix=prefix, **_stream_kw(HEAVY))
                        # What the call wrote, split into answer and reasoning:
                        # generating is where HEAVY time goes, and which of the
                        # two dominates decides what would shorten it (a more
                        # compact answer format, or less reasoning).
                        _ans = len(resp or "")
                        _rsn = len(_thoughts if isinstance(_thoughts, str)
                                   else (json.dumps(_thoughts, default=str) if _thoughts else ""))
                        _heavy_out["calls"] += 1
                        _heavy_out["answer"] += _ans
                        _heavy_out["reasoning"] += _rsn
                        print(f"{_hlog} batch {label} complete ({count} tokens; wrote "
                              f"{_ans:,} chars of answer, {_rsn:,} of reasoning)", flush=True)
                        if _heavy_json:
                            _secs, _cross = _heavy_json_parse(resp, set(asvs_sections))
                            if _secs:
                                _missing = [x for x in asvs_sections
                                            if x not in {d["id"] for d in _secs}]
                                if _missing and _heavy_json_reask and count + 200 <= limit:
                                    print(f"{_hlog} batch {label}: JSON answer has no entry for "
                                          f"{', '.join(_missing)}; asking again for those",
                                          flush=True)
                                    _ask = (user + "\n\nThis time answer for ONLY these "
                                            "requirements: " + ", ".join(_missing) + ". One "
                                            "entry in \"sections\" for each of them (a "
                                            "one-line verdict is enough when there is "
                                            "nothing to report), and an empty "
                                            "cross_cutting object.\n")
                                    try:
                                        r2, t2 = await call_llm(
                                            provider=HEAVY["provider"], model=HEAVY["model"],
                                            messages=[{"role": "user", "content": _ask}],
                                            parameters=HEAVY["params"],
                                            timeout=HEAVY["timeout"],
                                            cache_prefix=prefix, **_stream_kw(HEAVY))
                                        _heavy_out["calls"] += 1
                                        _heavy_out["answer"] += len(r2 or "")
                                        _heavy_out["reasoning"] += len(
                                            t2 if isinstance(t2, str)
                                            else (json.dumps(t2, default=str) if t2 else ""))
                                        _s2, _ = _heavy_json_parse(r2, set(_missing))
                                        _order = {x: i for i, x in enumerate(asvs_sections)}
                                        _secs = sorted(_secs + _s2,
                                                       key=lambda d: _order.get(d["id"], 10**6))
                                        _missing = [x for x in _missing
                                                    if x not in {d["id"] for d in _s2}]
                                        print(f"{_hlog} batch {label}: second answer gave "
                                              f"{len(_s2)} of them", flush=True)
                                    except Exception as _re:
                                        print(f"{_hlog} batch {label}: asking again failed "
                                              f"({type(_re).__name__}: {str(_re)[:120]})",
                                              flush=True)
                                if _missing:
                                    print(f"{_hlog} batch {label}: JSON answer has no entry for "
                                          f"{', '.join(_missing)} (handled as missing sections)",
                                          flush=True)
                                _fill_files(_secs, list(dict.fromkeys(
                                    _unit_path.get(_k, _k) for _k in batch)), list(relevant_files))
                                if _ver_on:
                                    _secs = await _verify_sections(_secs, label)
                                return _heavy_json_render(_secs, _cross, _req_names)
                            # Not usable JSON: ask once more, in prose.
                            print(f"{_hlog} batch {label}: answer is not usable JSON "
                                  f"({len(resp or '')} chars); asking again in the prose format",
                                  flush=True)
                            _p_prefix = prefix.replace(_JSON_FMT, _PROSE_FMT)
                            _p_user = user.replace(_TAIL_JSON, _TAIL_PROSE)
                            resp, _thoughts = await call_llm(
                                provider=HEAVY["provider"], model=HEAVY["model"],
                                messages=[{"role": "user", "content": _p_user}],
                                parameters=HEAVY["params"],
                                timeout=HEAVY["timeout"],
                                cache_prefix=_p_prefix, **_stream_kw(HEAVY))
                            _heavy_out["calls"] += 1
                            _heavy_out["answer"] += len(resp or "")
                            print(f"{_hlog} batch {label} complete in prose "
                                  f"({len(resp or ''):,} chars of answer)", flush=True)
                        return resp
                    except Exception as e:
                        print(f"{_hlog} batch {label} FAILED: {e}", flush=True)
                        return f"[Analysis failed for batch {label}: {str(e)[:200]}]"

                async def _heavy_send(items, prefix, label, precount=None, slim_ok=True,
                                      lim=None):
                    limit = lim or HEAVY_PROMPT_CEILING
                    user = user_template + "".join(v for _, v in items) + _req_tail
                    count = precount if precount is not None else _count_prompt(prefix, user)
                    # ONE STEP OUT OF THE BATCH. What these files call in
                    # files that are not in this batch, when there is room:
                    # short functions in full, long ones by signature. The
                    # prompt asks the model to follow a call before judging,
                    # and to answer INCONCLUSIVE when it cannot see the
                    # callee; this puts the callee in front of it.
                    if _called_on and count + 1200 <= limit:
                        _cb = _called_block([k for k, _ in items],
                                            min(_called_max, limit - count - 600))
                        if _cb:
                            _u2 = user_template + "".join(v for _, v in items) + _cb + _req_tail
                            _c2 = _count_prompt(prefix, _u2)
                            if _c2 <= limit:
                                user, count = _u2, _c2
                    if count <= limit:
                        out = await _heavy_once(user, prefix, label, count)
                        # The server counted more than we did. Our count is an
                        # estimate; the server's is the truth. Redo once against
                        # a ceiling 8% lower, which splits or trims the batch,
                        # instead of failing it the same way every retry round.
                        if (lim is None and (out or "").startswith("[Analysis failed")
                                and "context window" in out.lower().replace("_", " ")):
                            _lower = int(limit * 0.92)
                            print(f"{_hlog} batch {label}: server rejected {count:,} counted "
                                  f"tokens as over its window; redoing against "
                                  f"{_lower:,}", flush=True)
                            return await _heavy_send(items, prefix, label, None,
                                                     slim_ok, _lower)
                        return out

                    prefix_cost = est_msg_tokens(
                        [{"role": "user", "content": prefix}],
                        HEAVY["provider"], HEAVY["model"])

                    # Splitting only helps while the prefix still leaves room
                    # for some code.
                    if len(items) > 1 and prefix_cost < limit:
                        mid = len(items) // 2
                        parts = []
                        for suffix, half in (("a", items[:mid]), ("b", items[mid:])):
                            parts.append(await _heavy_send(half, prefix, label + suffix,
                                                           lim=lim))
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
                                                 slim_ok=False, lim=lim)

                    # One file, slimmest prefix, still over. Cut the file.
                    key, entry = items[0]
                    room = max(1024, limit - prefix_cost - user_template_tokens - 512)
                    kept = entry
                    for _ in range(12):
                        trial = user_template + kept + _trunc_note + _req_tail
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
                    _unit_kind[key] = "sliced"          # not read in full
                    user = user_template + kept + _trunc_note + _req_tail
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

        # =============================================================
        # GUARDRAIL: distinguish "no work needed" from "all work failed"
        # =============================================================
        # Before this guardrail, a bundle with zero opus_batches (code
        # inventory determined nothing relevant to audit) fell through
        # to the same `analysis_results == []` path as a bundle whose
        # batches all crashed, and both returned the same `error:
        # "All analysis batches failed"` envelope. The orchestrator's
        # parser couldn't recognize the envelope as bundled output,
        # silently attributed the error JSON to the first section,
        # and emitted "did not return per-section output" stubs for
        # the rest. The stored stubs were then read by the consolidator
        # as legitimate N/A.
        #
        # The two cases need different handling:
        #   - 0 batches      => no relevant code; legitimate N/A
        #   - all crashed    => real failure; surface loudly
        if not opus_batches:
            print(
                f"[bundle {bundle_label}] no Heavy batches needed (code inventory "
                f"determined no relevant implementation); emitting per-section N/A",
                flush=True,
            )
            per_section_na = {}
            for sid in asvs_sections:
                desc = asvs_descriptions.get(sid, f"ASVS Requirement {sid}")
                na_body = (
                    f"## ASVS-{sid}\n\n"
                    f"**Status:** N/A\n\n"
                    f"**Reason:** Code inventory of the audited scope determined "
                    f"that no implementation relevant to this requirement exists "
                    f"in the repository. The framework does not appear to provide "
                    f"functionality covered by ASVS {sid}.\n"
                )
                report = _format_section_report(
                    sid, desc,
                    repo_name, audit_date,
                    len(relevant_files), len(filtered_files), skipped_count,
                    {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
                    na_body, "",
                )
                per_section_na[sid] = {
                    "report": report,
                    "findings": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
                    "files_analyzed": len(relevant_files),
                    "files_total": len(filtered_files),
                    "files_skipped": skipped_count,
                    "status": "N/A",
                    "reason": "no_relevant_code",
                }
            return {"outputText": json.dumps({
                "mode": "bundled",
                "asvs_sections": asvs_sections,
                "per_section": per_section_na,
                "bundle_status": "no_relevant_code",
            })}

        analysis_results = await asyncio.gather(*[
            analyze_batch(i, batch)
            for i, batch in enumerate(opus_batches)
        ])

        attempted = len(opus_batches)

        # =============================================================
        # RETRY THE BATCHES THAT FAILED
        # =============================================================
        # A batch that raises returns a "[Analysis failed ...]" sentinel and
        # is then filtered out below. With one batch in the bundle that means
        # one transient provider error costs every section the bundle covers,
        # and nothing retries it: llm_service has a five-attempt backoff
        # budget, but it only opens for errors its classifier recognises.
        #
        # Measured, run 07aacba: two bundles died with attempted=1 on
        #   litellm.InternalServerError: OpenAIException - Connection error.
        # which that classifier did not match, so the budget went unused.
        # Twelve ASVS requirements -- 3.7.2-3.7.5, 4.1.1-4.1.5, 4.2.1-4.2.3 --
        # were never analysed, and nine of them reached the published report
        # as "Fail" with no finding behind them.
        #
        # Classifying provider errors correctly is the primary fix and belongs
        # in llm_service. This is the backstop for the next error string it
        # does not know: retry at THIS layer, where the cost of being wrong is
        # one extra call and the cost of not retrying is a whole bundle.
        #
        # Only failed indices are retried. A failure is never written to
        # analysis_cache_ns, so the retry genuinely re-runs, while the cache
        # check at the top of analyze_batch keeps a successful sibling from
        # being re-sent.
        _batch_retries = int(os.environ.get("ASVS_BATCH_RETRIES", "2"))
        # Retrying these cannot change the outcome, and a context-window
        # failure in particular must stay fast so the fit-and-split ladder
        # above sees it immediately rather than after three sleeps.
        _TERMINAL_SENTINEL = (
            "contextwindowexceeded", "context_window_exceeded", "context window",
            "authenticationerror", "badrequesterror", "notfounderror",
            "permissiondenied", "invalid api key", "invalid_api_key",
        )

        def _is_retryable(sentinel):
            _s = (sentinel or "").lower()
            return not any(_t in _s for _t in _TERMINAL_SENTINEL)

        if _batch_retries > 0:
            _res = list(analysis_results)
            for _round in range(1, _batch_retries + 1):
                _todo = [i for i, r in enumerate(_res)
                         if (not r or r.startswith("[Analysis failed"))
                         and _is_retryable(r)]
                if not _todo:
                    break
                # A 503 from llmao is usually a deployment restarting, which
                # takes minutes; 5s and 10s (the old waits) both landed inside
                # the same outage on 2026-12-08. ASVS_BATCH_RETRY_DELAY (60s)
                # doubles each round, up to 5 minutes.
                try:
                    _base = float(os.environ.get("ASVS_BATCH_RETRY_DELAY") or 60)
                except ValueError:
                    _base = 60.0
                _delay = min(300.0, _base * (2 ** (_round - 1)))
                print(f"[bundle {bundle_label}] retrying {len(_todo)} of "
                      f"{attempted} failed batch(es) after {_delay:.0f}s "
                      f"(round {_round}/{_batch_retries})", flush=True)
                await asyncio.sleep(_delay)
                # A retry into a model that is still down fails the same
                # way, after its full timeout. Ask for one word first, and
                # wait while there is no answer (ASVS_OUTAGE_MAX_WAIT seconds
                # at most, default 1800; 0 = do not wait).
                try:
                    _out_max = float(os.environ.get("ASVS_OUTAGE_MAX_WAIT") or 1800)
                except ValueError:
                    _out_max = 1800.0
                _waited, _step = 0.0, 60.0
                while _out_max > 0:
                    try:
                        await call_llm(provider=HEAVY["provider"], model=HEAVY["model"],
                                       messages=[{"role": "user", "content": "Reply with the one word: ok"}],
                                       parameters={"max_tokens": 16}, timeout=90)
                        break
                    except Exception as _pe:
                        if _waited >= _out_max:
                            print(f"[bundle {bundle_label}] {HEAVY['model']} still not answering "
                                  f"after {_waited:.0f}s; retrying anyway", flush=True)
                            break
                        print(f"[bundle {bundle_label}] {HEAVY['model']} is not answering "
                              f"({type(_pe).__name__}); waiting {_step:.0f}s before the retry",
                              flush=True)
                        await asyncio.sleep(_step)
                        _waited += _step
                        _step = min(300.0, _step * 2)
                _again = await asyncio.gather(*[
                    analyze_batch(i, opus_batches[i]) for i in _todo])
                _won = 0
                for _i, _r in zip(_todo, _again):
                    if _r and not _r.startswith("[Analysis failed"):
                        _res[_i] = _r
                        _won += 1
                print(f"[bundle {bundle_label}] retry round {_round} "
                      f"recovered {_won} of {len(_todo)}", flush=True)
            _skipped = [i for i, r in enumerate(_res)
                        if r and r.startswith("[Analysis failed")
                        and not _is_retryable(r)]
            if _skipped:
                print(f"[bundle {bundle_label}] {len(_skipped)} batch(es) "
                      f"failed terminally and were not retried", flush=True)
            analysis_results = _res

        # WHAT WAS READ, for the report's coverage statement: each file by the
        # most of it any successful call was shown.
        _read = {}
        _split_need, _split_got = {}, {}
        # Pieces of a file that had already been cut to its selected parts.
        _was_sliced = {_u["path"] for _u in _units if _u["kind"] == "part" and _u.get("of") == "sliced"}
        for _u in _units:
            if _u["kind"] == "part":
                _split_need[_u["path"]] = _split_need.get(_u["path"], 0) + 1
        for _b, _r in zip(_all_batches, analysis_results):
            if not _r or _r.startswith("[Analysis failed"):
                continue
            for _k in _b:
                _kd, _pp = _unit_kind.get(_k, "whole"), _unit_path.get(_k, _k)
                if _kd == "part":
                    _split_got[_pp] = _split_got.get(_pp, 0) + 1
                    _kd = "sliced"
                    if _split_got[_pp] >= _split_need[_pp] and _pp not in _was_sliced:
                        _kd = "whole"
                _new = {"whole": 3, "sliced": 2, "card": 1}.get(_kd, 2)
                _read[_pp] = max(_read.get(_pp, 0), _new)
        analysis_results = [r for r in analysis_results if r and not r.startswith("[Analysis failed")]
        failed_batches = attempted - len(analysis_results)

        if not analysis_results:
            # GUARDRAIL: opus_batches existed (work was attempted) but
            # every batch crashed. Tag the envelope so the orchestrator's
            # parser recognizes this as a real failure rather than a
            # bundled mode-output. See asvs_orchestrate.py
            # `_parse_audit_output` error-envelope branch.
            print(
                f"[bundle {bundle_label}] ALL HEAVY BATCHES FAILED "
                f"(attempted={attempted}); returning error envelope",
                flush=True,
            )
            return {"outputText": json.dumps({
                "error": "All analysis batches failed",
                "asvs_sections": asvs_sections,
                "attempted_batches": attempted,
                "bundle_status": "all_batches_failed",
            })}

        # =============================================================
        # Step 5: Consolidation across batches [T8 — lazy rounds]
        # =============================================================
        # ASVS_BUNDLE_MERGE: "code" (default) merges batch results by section
        # without a model call (see _code_merge); "llm" restores the
        # SYNTHESIS_TIER merge for every multi-batch bundle.
        _merge_mode = (os.environ.get("ASVS_BUNDLE_MERGE") or "code").strip().lower()
        _coded = None
        if len(analysis_results) > 1 and _merge_mode == "code":
            _coded = _code_merge(analysis_results, asvs_sections,
                                 lambda m: print(f"[bundle {bundle_label}] {m}", flush=True))
            if _coded is not None:
                print(f"[bundle {bundle_label}] merged {len(analysis_results)} batch results "
                      f"by section in code (no model call)", flush=True)
        if len(analysis_results) == 1:
            consolidated_analysis = analysis_results[0]
        elif _coded is not None:
            consolidated_analysis = _coded
        elif len(analysis_results) <= 4:
            print(f"[bundle {bundle_label}] consolidating {len(analysis_results)} results (single-pass)", flush=True)
            consolidated_analysis = await _single_pass_consolidate(
                analysis_results, combined_asvs_description, SYNTHESIS_TIER,
            )
        else:
            print(f"[bundle {bundle_label}] consolidating {len(analysis_results)} results (multi-round)", flush=True)
            consolidated_analysis = await _multi_round_consolidate(
                analysis_results, combined_asvs_description, SYNTHESIS_TIER,
                SYNTHESIS_CONTEXT,
            )

        # =============================================================
        # Step 5.5: Recover sections the analysis wrote without a heading
        # =============================================================
        # The splitter needs a heading carrying each section's id. When the
        # consolidating model leaves one out, the section is marked SECTION
        # PARSE FAILED with the raw analysis attached -- loud, but the
        # section's verdict is lost: on the 2026-11-07 webapp run,
        # 2.2.2 and 2.2.3 of bundle 2.1.1 failed this way and 2.2.3 had no
        # status anywhere in the consolidated report. The analysis usually
        # does discuss the section, just not under a heading. One MEDIUM call
        # with thinking off copies what it says about each missing section
        # under a proper heading; it reads ~25k tokens and writes a few
        # thousand, against the HEAVY batches it saves re-running.
        # ASVS_BUNDLE_RECOVER_SECTIONS=false turns it off.
        _tail_at = re.search(r'##\s*Cross-cutting Architecture Observations',
                             consolidated_analysis or "")
        _body_only = (consolidated_analysis[:_tail_at.start()] if _tail_at
                      else (consolidated_analysis or ""))
        _missing = [s for s in asvs_sections if s not in _headed_ids(_body_only, asvs_sections)]

        # ---- Step 5.4: re-consolidate the missing sections ----------
        # The relocation pass below can only move text the analysis already
        # contains. When the consolidation was TRUNCATED at the output limit
        # the text was never written, so it recovers nothing: on the
        # 2026-11-09 and 2026-11-10 runs every "0 recovered" followed a
        # finish_reason=length on the consolidation call.
        #
        # So before asking anything to relocate, re-run the consolidation
        # over the SAME batch results asking only for the sections that are
        # missing. The output is then bounded to two or three sections
        # instead of six and fits comfortably in the same budget. Nothing is
        # re-analysed and no HEAVY call is repeated -- this is the merge step
        # again, over the results already in hand.
        #
        # ASVS_BUNDLE_RECONSOLIDATE=false turns it off.
        if (_missing and consolidated_analysis and analysis_results
                and (os.environ.get("ASVS_BUNDLE_RECONSOLIDATE") or "").strip().lower()
                not in ("0", "false", "no", "off")):
            print(f"[bundle {bundle_label}] {len(_missing)} section(s) missing "
                  f"({', '.join(_missing)}); re-consolidating just those from "
                  f"the {len(analysis_results)} batch result(s)", flush=True)
            _sub_desc = "\n".join(
                f"- ASVS-{sid}: {asvs_descriptions.get(sid, f'ASVS Requirement {sid}')}"
                for sid in _missing)
            try:
                _sub = await _single_pass_consolidate(
                    analysis_results,
                    f"{_sub_desc}\n\nWrite ONLY these "
                    f"{len(_missing)} section(s), each under its own "
                    f"`## ASVS-<id>: <title>` heading. Ignore every other "
                    f"requirement in the batch results.",
                    SYNTHESIS_TIER,
                )
            except Exception as _rc_err:
                _sub = ""
                print(f"[bundle {bundle_label}] re-consolidation failed "
                      f"({type(_rc_err).__name__}: {_rc_err})", flush=True)
            # Splice in only the sections it actually headed, ahead of the
            # cross-cutting tail so the splitter sees them in the body.
            _rc_got = [s for s in _missing if s in _headed_ids(_sub or "", _missing)]
            if _rc_got:
                _cut = _tail_at.start() if _tail_at else len(consolidated_analysis)
                consolidated_analysis = (consolidated_analysis[:_cut]
                                         + "\n\n" + (_sub or "").strip() + "\n\n"
                                         + consolidated_analysis[_cut:])
                _tail_at = re.search(
                    r'##\s*Cross-cutting Architecture Observations',
                    consolidated_analysis)
                _body_only = (consolidated_analysis[:_tail_at.start()]
                              if _tail_at else consolidated_analysis)
                _missing = [s for s in asvs_sections
                            if s not in _headed_ids(_body_only, asvs_sections)]
            print(f"[bundle {bundle_label}] re-consolidation: "
                  f"{len(_rc_got)} recovered"
                  + (f" ({', '.join(_rc_got)})" if _rc_got else "")
                  + (f"; still missing: {', '.join(_missing)}" if _missing
                     else ""), flush=True)

        if (_missing and consolidated_analysis
                and (os.environ.get("ASVS_BUNDLE_RECOVER_SECTIONS") or "").strip().lower()
                not in ("0", "false", "no", "off")):
            _rec_cfg = tier("MEDIUM", reasoning_effort=None)
            print(f"[bundle {bundle_label}] {len(_missing)} section(s) have no heading in "
                  f"the analysis ({', '.join(_missing)}); asking {_rec_cfg['model']} to "
                  f"place what it says about them under headings", flush=True)
            _rec_reqs = "\n".join(
                f"- ASVS-{sid}: {asvs_descriptions.get(sid, f'ASVS Requirement {sid}')}"
                for sid in _missing)
            _rec_prompt = (
                f"Below is a security analysis of ASVS sections {', '.join(asvs_sections)}. "
                f"It has no section heading for {', '.join(_missing)}, so those sections "
                f"cannot be split out of it.\n\n"
                f"For each of these sections, write a heading line exactly "
                f"`## ASVS-<id>: <requirement title>`, then everything the analysis says "
                f"about that requirement: each finding with its severity heading, "
                f"description, file and line references and remediation, and the verdict. "
                f"Copy from the analysis. Do not add findings, change severities, or "
                f"write analysis of your own. If the analysis says nothing about a "
                f"section, write its heading and then exactly: "
                f"`The analysis does not address this requirement.`\n\n"
                f"Write only those sections, nothing else.\n\n"
                f"Requirements:\n{_rec_reqs}\n\n"
                f"ANALYSIS:\n\n{_body_only}")
            try:
                async with medium_semaphore:
                    _rec_text, _ = await call_llm(
                        provider=_rec_cfg["provider"], model=_rec_cfg["model"],
                        messages=[{"role": "user", "content": _rec_prompt}],
                        parameters=_rec_cfg["params"], timeout=_rec_cfg["timeout"],
                        **_stream_kw(_rec_cfg))
            except Exception as _re_err:
                _rec_text = ""
                print(f"[bundle {bundle_label}] section recovery call failed "
                      f"({type(_re_err).__name__}: {_re_err}); those sections stay FAILED",
                      flush=True)
            # Keep only sections the reply headed and actually discussed; a
            # "does not address" answer leaves the section FAILED, since the
            # analysis did not cover it.
            _rec_got = []
            _rec_parts = []
            if _rec_text:
                _marks = sorted((m.start(), m.group("id"))
                                for m in _SECTION_HEADING_RE.finditer(_rec_text)
                                if m.group("id") in _missing)
                _seen = set()
                for _i, (_pos, _sid) in enumerate(_marks):
                    if _sid in _seen:
                        continue
                    _seen.add(_sid)
                    _end = _marks[_i + 1][0] if _i + 1 < len(_marks) else len(_rec_text)
                    _part = _rec_text[_pos:_end].strip()
                    _first, _, _rest = _part.partition("\n")
                    if "does not address this requirement" in _rest[:200] and len(_rest.strip()) < 200:
                        continue
                    _rec_parts.append(
                        f"## ASVS-{_sid}: {asvs_descriptions.get(_sid, '')}".rstrip(": ")
                        + f"\n\n> Recovered: the consolidated analysis discussed this "
                        f"section without a heading for it; this text was placed under "
                        f"the heading by a follow-up call ({_rec_cfg['model']}), copied "
                        f"from that analysis.\n\n" + _rest.strip() + "\n")
                    _rec_got.append(_sid)
            if _rec_got:
                _insert = "\n\n" + "\n\n".join(_rec_parts) + "\n\n"
                _cut = _tail_at.start() if _tail_at else len(consolidated_analysis)
                consolidated_analysis = (consolidated_analysis[:_cut] + _insert
                                         + consolidated_analysis[_cut:])
            _rec_left = [s for s in _missing if s not in _rec_got]
            print(f"[bundle {bundle_label}] section recovery: {len(_rec_got)} recovered"
                  + (f" ({', '.join(_rec_got)})" if _rec_got else "")
                  + (f"; still FAILED: {', '.join(_rec_left)}" if _rec_left else ""),
                  flush=True)

        # =============================================================
        # Step 6: Split bundled output per section
        # =============================================================
        per_section = _split_bundled_output(
            consolidated_analysis, asvs_sections, asvs_descriptions,
            repo_name, audit_date,
            len(relevant_files), len(filtered_files), skipped_count,
        )

        # PARTIAL-FAILURE GUARDRAIL. Some but not all Opus batches failed
        # (typically a HEAVY-tier timeout). The survivors cover only a SUBSET
        # of files, so a section showing zero findings may reflect un-analyzed
        # code. Mark every section's report INCOMPLETE. This is applied AFTER
        # the split, not to consolidated_analysis: the splitter keeps only text
        # under section headings, so a prefix above the first heading would be
        # discarded.
        if failed_batches > 0:
            print(
                f"[bundle {bundle_label}] WARNING: {failed_batches}/{attempted} "
                f"Heavy batches FAILED (likely timeout); section coverage is PARTIAL",
                flush=True,
            )
            _incomplete_marker = (
                f"> **⚠️ ANALYSIS INCOMPLETE — {failed_batches} of {attempted} "
                f"analysis batches failed (likely HEAVY-tier timeout).**\n"
                f"> The files in the failed batch(es) were NOT analyzed. A "
                f"result of \"no findings\" may reflect un-analyzed code, not "
                f"verified-clean code. Re-run before treating as audited.\n\n"
            )
            for _sid in per_section:
                per_section[_sid]["report"] = _incomplete_marker + per_section[_sid]["report"]
                per_section[_sid]["failed_batches"] = failed_batches
                per_section[_sid]["attempted_batches"] = attempted

        envelope = {
            "mode": "bundled",
            "asvs_sections": asvs_sections,
            "per_section": per_section,
            "raw_consolidated": consolidated_analysis,
            "metadata": {
                "files_analyzed": len(relevant_files),
                "files_total": len(filtered_files),
                "files_skipped": skipped_count,
                "opus_batches": len(opus_batches),
                "read_whole": sorted(p for p, v in _read.items() if v == 3),
                "read_in_part": sorted(p for p, v in _read.items() if v == 2),
                "read_declarations": sorted(p for p, v in _read.items() if v == 1),
                "source_check": {k: v for k, v in _ver.items() if k != "memo"},
                "repo": repo_name,
                "audit_date": audit_date,
            },
        }

        total_findings = sum(
            sum(s["findings"].values()) for s in per_section.values()
        )
        if _ver_on and not _heavy_json:
            print(f"[bundle {bundle_label}] WARN: ASVS_VERIFY_ABSENCE needs "
                  f"ASVS_HEAVY_OUTPUT=json; no finding was checked against the source", flush=True)
        elif _ver["checked"]:
            print(f"[bundle {bundle_label}] source check: {_ver['checked']} finding(s) checked "
                  f"against the source: {_ver['confirmed']} confirmed, {_ver['withdrawn']} "
                  f"withdrawn, {_ver['unsure']} not settled, {_ver['failed']} not checked "
                  f"({_ver['calls']} calls; whole-source search for {_ver['searched']}, "
                  f"input cleaning shown for {_ver.get('cleaners', 0)}, "
                  f"route gate shown for {_ver.get('gates', 0)}, "
                  f"settings outside the code shown for {_ver.get('settings', 0)})", flush=True)
        print(f"[bundle {bundle_label}] done: {len(asvs_sections)} sections, {total_findings} findings"
              + (f"; HEAVY wrote {_heavy_out['answer']:,} chars of answer and "
                 f"{_heavy_out['reasoning']:,} of reasoning in {_heavy_out['calls']} call(s)"
                 if _heavy_out["calls"] else ""), flush=True)
        return {"outputText": json.dumps(envelope, default=str)}

    finally:
        await http_client.aclose()
