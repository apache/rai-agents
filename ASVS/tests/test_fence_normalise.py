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

"""A code fence written inside a sentence must not eat the report.

The real input below is lifted from run 7a695d9's consolidated.md, where the
extraction model put a fenced block in the middle of a sentence:

    The expression ```rust
    1u64 << val
    ``` is evaluated for all register values val where val >= 32.

Neither fence is what it looks like. An opening ``` must be the first thing on
its line, so the first one is read as an inline code span. A closing ``` must
have nothing after it, so the third -- with prose following -- is read as a NEW
opening fence whose info string is that prose. The report lost 42 lines to two
code blocks, including all 34 lines of FINDING-002: heading, table and
description rendered as source, with nothing to tell a reader it was there.

_normalize_fences is extracted from the agent source, not copied. It is applied
to the structured description and remediation fields BEFORE rendering, where
the string has known ends -- which is why it is safe and why repairing the
assembled report was not.

If markdown-it-py is installed the test also parses before and after and
asserts the swallowing really is gone; without it the string assertions still
hold and the test says it skipped that part.
"""

import pathlib
import re
import sys
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"

BROKEN = (
    "The expression ```rust\n"
    "1u64 << val\n"
    "``` is evaluated for all register values val where val >= 32. Since val "
    "is a u8 (range 0-255) read from the bytes array, values in the range "
    "64-255 cause the shift amount to exceed the 64-bit width of u64, "
    "resulting in a runtime panic and Denial of Service."
)

WELL_FORMED = (
    "Cap the value at 63 before the shift:\n"
    "\n"
    "```rust\n"
    "let capped = val.min(63);\n"
    "kxq1_sum += 1.0 / (1u64 << capped) as f64;\n"
    "```"
)


def load():
    src = (AGENTS / "asvs_consolidate.py").read_text()
    a = src.index("        def _normalize_fences(text):")
    b = src.index('            return "\\n".join(out)\n', a) + len('            return "\\n".join(out)\n')
    ns = {}
    exec(compile(textwrap.dedent(src[a:b]), "fences", "exec"), ns)
    return ns["_normalize_fences"]


def fence_lines(text):
    return [i for i, l in enumerate(text.split("\n"), 1)
            if l.lstrip().startswith("```")]


def swallowed(text):
    """Lines of markdown structure that a CommonMark parser puts inside a
    fenced block. Uses markdown-it when available, else a scanner that
    applies the same two fence rules."""
    try:
        from markdown_it import MarkdownIt
        bad = []
        for tok in MarkdownIt("commonmark").parse(text):
            if tok.type == "fence":
                for l in tok.content.split("\n"):
                    if re.match(r"^(#{2,6} |\| |\*\*|---\s*$)", l):
                        bad.append(l)
        return bad, "markdown-it"
    except ImportError:
        bad, inside = [], False
        for l in text.split("\n"):
            s = l.lstrip()
            if s.startswith("```") and (not inside or s.rstrip() == "```"):
                inside = not inside
                continue
            if inside and re.match(r"^(#{2,6} |\| |\*\*|---\s*$)", s):
                bad.append(l)
        return bad, "builtin scanner"


def main():
    norm = load()
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label}" + (f"  [{detail}]" if detail and not ok else ""))

    print("=== the real broken field from run 7a695d9 ===")
    fixed = norm(BROKEN)
    print("  input :", repr(BROKEN.split("\n")[0]))
    print("  output:", " / ".join(repr(l) for l in fixed.split("\n")[:4]))
    check("the mid-sentence opener is moved onto its own line",
          fixed.split("\n")[1].strip() == "```rust")
    check("the prose after the closer becomes its own line",
          any(l.strip() == "```" for l in fixed.split("\n")))
    check("the prose survives verbatim",
          "is evaluated for all register values val where val >= 32." in fixed)
    check("the code survives verbatim", "1u64 << val" in fixed)
    # Count backtick RUNS, not lines that start with one: the point of the
    # transform is that a run moves onto its own line, so the line count
    # changes while the number of fences must not.
    check("no fence was invented or removed",
          fixed.count("```") == BROKEN.count("```"),
          f'{BROKEN.count("```")} -> {fixed.count("```")}')
    check("the fences now each own a line",
          len(fence_lines(fixed)) == fixed.count("```"),
          f'{len(fence_lines(fixed))} of {fixed.count("```")}')
    check("nothing was deleted (only newlines added)",
          "".join(fixed.split()) == "".join(BROKEN.split()))

    print("\n=== does it still swallow the report? ===")
    doc_before = BROKEN + "\n\n**Remediation**\n\n" + WELL_FORMED + \
        "\n\n---\n\n#### FINDING-002: Next finding\n\n| a | b |\n| --- | --- |\n"
    doc_after = fixed + "\n\n**Remediation**\n\n" + WELL_FORMED + \
        "\n\n---\n\n#### FINDING-002: Next finding\n\n| a | b |\n| --- | --- |\n"
    bad_before, how = swallowed(doc_before)
    bad_after, _ = swallowed(doc_after)
    print(f"  (checked with {how})")
    check("the broken field swallows markdown", len(bad_before) > 0,
          "expected it to be broken")
    check("the normalised field swallows none", len(bad_after) == 0,
          f"still swallows {len(bad_after)}: {bad_after[:3]}")

    print("\n=== it leaves good text alone ===")
    for label, s in [("well-formed fenced block", WELL_FORMED),
                     ("no fences at all", "Just prose about `pos + n` and nothing else."),
                     ("inline single backticks", "The expression `1u64 << val` overflows."),
                     ("empty string", ""),
                     ("fence with a language token", "```rust\nlet x = 1;\n```"),
                     ("indented fence in a list", "- item\n\n  ```rust\n  let x = 1;\n  ```")]:
        check(f"unchanged: {label}", norm(s) == s, repr(norm(s))[:70])

    print("\n=== idempotent ===")
    check("normalising twice changes nothing more", norm(fixed) == fixed)

    print("\n=== non-string and None are safe ===")
    check("None", norm(None) is None)
    check("no backticks returns input", norm("plain") == "plain")

    print("\nKey properties:")
    print("  - only newlines are added: no fence invented, none deleted, no")
    print("    text lost, so the repair cannot change what the finding says")
    print("  - it runs on one structured field, whose ends are known, which is")
    print("    why it cannot shift fence parity for the rest of the report --")
    print("    the reason repairing the assembled document was rejected")
    print("  - well-formed fields, including indented fences in lists, are")
    print("    returned byte-identical")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
