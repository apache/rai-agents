#!/usr/bin/env python3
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

"""A truncated consolidation must not poison the reports it does produce.

When the consolidating model hits its output ceiling it stops mid-document, so
the sections at the END of the bundle's list never get a heading and the
splitter cannot find them. Measured on the two concurrent runs of 2026-11-10:

    24 of 116 consolidation calls hit finish_reason=length, every one at
    max_tokens=16000. All 7 resulting parse failures were in the last three
    positions of their bundle; six were dead last.

The splitter marks those sections FAILED, which is right. Two things it did
alongside that were not:

  1. It counted the findings in the raw dump it attaches. The dump is the whole
     bundle's analysis, so a parse-failed section was charged every finding in
     the bundle. Median findings per bundle on those runs: 2 across the 112
     clean bundles, 24 across the 6 with a parse failure.

  2. It wrapped that dump in a bare ``` fence. A security analysis is full of
     ```-fenced code, so the wrapper closed at the first inner fence and the
     rest leaked out as markdown -- the same mechanism that put 638 lines of
     consolidated.md inside a code block on 2026-11-05.

_split_bundled_output and its helpers are extracted from the agent, so the real
splitter runs here.
"""

import pathlib
import re
import sys
import textwrap

AGENT = (pathlib.Path(__file__).resolve().parent.parent
         / "agents" / "asvs_bundle.py")
SRC = AGENT.read_text()


def load():
    """Rebuild the splitter and the helpers it closes over."""
    def block(start, end, after=0):
        a = SRC.index(start, after)
        b = SRC.index(end, a) + len(end)
        # NOT textwrap.dedent: these functions contain f-strings whose body
        # lines start at column 0 (table rows, "{body}"), so the common
        # prefix is empty and dedent does nothing. Strip exactly the 8-space
        # nesting of run() from the lines that have it, and leave string
        # content alone.
        return "\n".join(l[8:] if l.startswith(" " * 8) else l
                         for l in SRC[a:b].split("\n"))

    ns = {"re": re, "os": __import__("os")}
    # _format_section_report is defined AFTER _split_bundled_output in the
    # agent, so its end anchor is the NEXT def rather than the splitter's.
    for start, end in [
        ("        def _short_asvs_summary(desc, max_chars=300):",
         "        def _count_findings(content):"),
        # End anchor is the LAST return, reached via the Fallback-2 block.
        # Slicing to the first "return counts" keeps only the finding-id
        # path, so a section with no ids falls off the end and returns None.
        ("        def _count_findings(content):",
         "Info(?:rmational)?', content, re.IGNORECASE))\n            return counts\n"),
        ("        _SECTION_HEADING_RE = re.compile(",
         "        )\n"),
        ("        def _headed_ids(text, wanted):",
         '                    if m.group("id") in wanted}\n'),
        ("        def _format_section_report(",
         "        def _empty_section_report("),
        ("        def _split_bundled_output(",
         "            return per_section\n"),
    ]:
        code = block(start, end)
        # Where the end anchor is the NEXT def, drop it from the slice.
        for _nxt in ("def _empty_section_report(", "def _count_findings("):
            if end.strip().startswith(_nxt) and _nxt in code:
                code = code[:code.index(_nxt)]
        exec(compile(code, "split", "exec"), ns)
    return ns


# A consolidation that stopped mid-document: six sections requested, only the
# first three ever got a heading, and the text is full of fenced code.
TRUNCATED = """## ASVS-8.2.3: Field-level access control

#### HIGH
**Finding ID:** ASVS-823-HIGH-001
The handler returns every column.

```python
def get(self, oid):
    return db.row(oid)          # no field filter
```

**Remediation:** project the allowed fields.

## ASVS-8.2.4: Adaptive controls

No findings. Verified clean.

## ASVS-8.3.1: Trusted service layer

#### MEDIUM
**Finding ID:** ASVS-831-MED-001
Authorization is decided in the template.

```yaml
roles:
  - admin
```

and the check never reaches the server. The remediation is to move it
"""

SECTIONS = ["8.2.3", "8.2.4", "8.3.1", "8.3.2", "8.3.3", "8.4.1"]
DESCRIPTIONS = {s: f"Requirement {s} text" for s in SECTIONS}


def main():
    ns = load()
    split = ns["_split_bundled_output"]
    count = ns["_count_findings"]
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label}"
              + (f"  [{detail}]" if detail and not ok else ""))

    per = split(TRUNCATED, SECTIONS, DESCRIPTIONS, "example/gateway",
                "2026-11-10", 13, 20, 7)

    print("=== every requested section still gets a report ===")
    check("six sections in, six out", len(per) == len(SECTIONS),
          f"got {sorted(per)}")

    headed = ns["_headed_ids"](TRUNCATED, SECTIONS)
    lost = [s for s in SECTIONS if s not in headed]
    print(f"  headed in the analysis : {sorted(headed)}")
    print(f"  lost to truncation     : {lost}")
    check("the lost ones are the TAIL of the list",
          lost == SECTIONS[-len(lost):], str(lost))

    print("\n=== a parse-failed section reports ZERO findings ===")
    for s in lost:
        n = sum(per[s]["findings"].values())
        check(f"{s} findings == 0", n == 0, f"got {n}")
    # ... while the sections that really do have findings keep them.
    print("  and the sections that were parsed keep theirs:")
    for s in sorted(headed):
        n = sum(per[s]["findings"].values())
        print(f"      {s}: {n} finding(s)")
    check("8.2.3 kept its HIGH", per["8.2.3"]["findings"]["High"] == 1,
          str(per["8.2.3"]["findings"]))
    check("8.3.1 kept its MEDIUM", per["8.3.1"]["findings"]["Medium"] == 1,
          str(per["8.3.1"]["findings"]))
    check("8.2.4 is genuinely clean", sum(per["8.2.4"]["findings"].values()) == 0)
    # The bug: the dump contains 2 finding ids, so each failed section used to
    # report 2. Prove the dump really is in there and really does carry them.
    _dump_ids = len(re.findall(r"ASVS-\d+-(?:HIGH|MED)", TRUNCATED))
    check(f"the attached dump does carry {_dump_ids} finding ids "
          f"(so this is not a vacuous pass)", _dump_ids == 2, str(_dump_ids))
    check("  yet the failed section still reports 0",
          sum(per[lost[0]]["findings"].values()) == 0)

    print("\n=== the failed report is still loud ===")
    for s in lost:
        r = per[s]["report"]
        check(f"{s} says PARSE FAILED", "SECTION PARSE FAILED" in r)
        check(f"  {s} warns against reading it as clean",
              "DO NOT READ AS CLEAN" in r)
        check(f"  {s} explains the 0", "reported as 0" in r)
        check(f"  {s} attaches the raw analysis",
              "def get(self, oid)" in r)

    print("\n=== the fence cannot be closed early by the payload ===")
    r = per[lost[0]]["report"]
    m = re.search(r"(?m)^(`{3,})\n", r[r.index("<details>"):])
    fence = m.group(1) if m else ""
    print(f"  payload's longest backtick run : "
          f"{max((len(x) for x in re.findall(r'`+', TRUNCATED)), default=0)}")
    print(f"  fence chosen                   : {len(fence)}")
    check("the fence is longer than any run in the payload",
          len(fence) > max((len(x) for x in re.findall(r"`+", TRUNCATED)),
                           default=0), f"fence={len(fence)}")
    check("so the fence string never occurs inside the payload",
          fence and fence not in TRUNCATED)

    print("\n=== does it still render? ===")
    try:
        from markdown_it import MarkdownIt
        mdit = MarkdownIt("commonmark")
        # The dump's own headings are SUPPOSED to be inside the fence -- it
        # is verbatim preformatted text. What must never be inside one is the
        # report's own furniture: its title, its Executive Summary table and
        # the </details> that closes the dump. Those are what escape when the
        # fence closes early.
        OWN = ("# Security Audit Report: ASVS", "| **Repository** |",
               "| **ASVS Requirement** |", "</details>")

        def escaped(doc):
            inside = []
            for tok in mdit.parse(doc):
                if tok.type == "fence":
                    inside += tok.content.split("\n")
            return [s for s in OWN
                    if any(s in l for l in inside)]

        check("the report's own title and table stay outside the fence",
              not escaped(r), str(escaped(r)))
        # And the old bare-``` form really does break on this same payload,
        # so the check above is a guard and not a property the payload
        # happens to satisfy anyway.
        old = r.replace(fence, "```")
        check("  (a bare ``` wrapper on this same payload DOES break)",
              len(escaped(old)) > 0,
              "payload would not have exposed the bug")
        print(f"      with a bare fence, these escape into the code block: "
              f"{escaped(old)}")
    except ImportError:
        print("  SKIP markdown-it not installed; string checks above still hold")

    print("\n=== a clean analysis is unaffected ===")
    clean = TRUNCATED + "\n## ASVS-8.3.2: x\n\nNo findings.\n" \
                        "\n## ASVS-8.3.3: y\n\nNo findings.\n" \
                        "\n## ASVS-8.4.1: z\n\nNo findings.\n"
    per2 = split(clean, SECTIONS, DESCRIPTIONS, "r", "d", 13, 20, 7)
    check("no section is marked FAILED",
          not any("PARSE FAILED" in v["report"] for v in per2.values()))
    check("findings are unchanged for the parsed sections",
          per2["8.2.3"]["findings"] == per["8.2.3"]["findings"])

    print("\nKey properties:")
    print("  - truncation still produces a loud FAILED report for the")
    print("    sections it loses: this fixes the counting, not the honesty")
    print("  - a failed section reports 0 findings, so the bundle total and")
    print("    the section report stop charging it the whole bundle's set")
    print("  - the dump's fence is computed from the payload, so a nested")
    print("    ``` cannot close it and leak the rest into the report")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
