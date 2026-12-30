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

"""Drive the per-bundle file-selection parser and path resolver.

Extracts the real helpers from asvs_bundle.py -- no copy -- and runs them
against the reply shapes a reasoning model actually produces and the path
shapes a cargo workspace actually has.

WHY: on a Rust project (run 0cf3cf6) file selection failed in 42 of
60 bundles, every one falling back to reading all 30 candidate files. Two
causes, which the old code could not distinguish because it never logged the
reply:

  - the extractor was re.search(r"\\{[\\s\\S]*\\}", raw), greedy from the first
    '{' to the LAST '}', so a model that answers and then keeps talking
    produces a span that is not valid JSON;
  - paths were compared by exact equality, so a reply naming src/hll/sketch.rs
    matched nothing when the scope list holds datasketches/src/hll/sketch.rs.
"""

import json
import pathlib
import re
import sys
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
START = "        def _balanced_span(s, open_ch, close_ch):"
END = "            return chosen, unmatched\n"


def load_helpers():
    src = (AGENTS / "asvs_bundle.py").read_text()
    a = src.index(START)
    b = src.index(END, a) + len(END)
    ns = {"re": re, "json": json}
    exec(compile(textwrap.dedent(src[a:b]), "selection", "exec"), ns)
    return ns["_parse_selection"], ns["_resolve_paths"]


SCOPE = [
    "datasketches/src/thetafamily/theta/bit_pack.rs",
    "datasketches/src/hll/sketch.rs",
    "datasketches/src/cpc/sketch.rs",
    "datasketches/src/codec/decode.rs",
    "datasketches/src/common/random.rs",
    "datasketches/src/hash/seed.rs",
]

# (label, raw reply, expected paths or None, expected cause substring or None)
PARSE_CASES = [
    ("plain json",
     '{"files": ["datasketches/src/hll/sketch.rs"]}',
     ["datasketches/src/hll/sketch.rs"], None),

    ("json then more prose -- the greedy-regex killer",
     'Here is my selection.\n{"files": ["a.rs", "b.rs"]}\n'
     'Note: I also considered {the codec module} but left it out.',
     ["a.rs", "b.rs"], None),

    ("two fenced blocks",
     '```json\n{"files": ["a.rs"]}\n```\nOn reflection:\n```json\n{"files": []}\n```',
     ["a.rs"], None),

    ("reasoning preamble with braces",
     'Thinking: the set {auth, codec} matters here.\n{"files": ["a.rs"]}',
     ["a.rs"], None),

    ("fenced block only",
     '```json\n{"files": ["datasketches/src/cpc/sketch.rs"]}\n```',
     ["datasketches/src/cpc/sketch.rs"], None),

    ("bare array",
     '["a.rs", "b.rs"]',
     ["a.rs", "b.rs"], None),

    ("different key name, single list value",
     '{"selected_files": ["a.rs"]}',
     ["a.rs"], None),

    ("explicitly empty",
     '{"files": []}',
     [], "0 files"),

    ("no json at all",
     'I cannot determine which files are relevant without more context.',
     [], "no JSON object or array"),

    ("empty reply",
     '',
     [], "empty reply"),

    ("truncated mid-object",
     '{"files": ["a.rs", "b.rs"',
     [], "no JSON object or array"),

    ("braces inside a string value",
     '{"note": "the set {a,b}", "files": ["a.rs"]}',
     ["a.rs"], None),
]

RESOLVE_CASES = [
    ("exact paths",
     ["datasketches/src/hll/sketch.rs", "datasketches/src/hash/seed.rs"],
     ["datasketches/src/hll/sketch.rs", "datasketches/src/hash/seed.rs"], []),

    ("crate prefix dropped -- the workspace killer",
     ["src/thetafamily/theta/bit_pack.rs", "src/hash/seed.rs"],
     ["datasketches/src/thetafamily/theta/bit_pack.rs",
      "datasketches/src/hash/seed.rs"], []),

    ("leading ./ and /",
     ["./datasketches/src/hll/sketch.rs", "/datasketches/src/hash/seed.rs"],
     ["datasketches/src/hll/sketch.rs", "datasketches/src/hash/seed.rs"], []),

    ("unique basename only",
     ["bit_pack.rs", "decode.rs"],
     ["datasketches/src/thetafamily/theta/bit_pack.rs",
      "datasketches/src/codec/decode.rs"], []),

    ("AMBIGUOUS basename is refused, not guessed",
     ["sketch.rs"],
     [], ["sketch.rs"]),

    ("unique tail wins over ambiguous basename",
     ["hll/sketch.rs"],
     ["datasketches/src/hll/sketch.rs"], []),

    ("invented path is reported, not silently dropped",
     ["datasketches/src/hll/sketch.rs", "src/does/not/exist.rs"],
     ["datasketches/src/hll/sketch.rs"], ["src/does/not/exist.rs"]),

    ("duplicates collapse",
     ["datasketches/src/hll/sketch.rs", "src/hll/sketch.rs", "hll/sketch.rs"],
     ["datasketches/src/hll/sketch.rs"], []),

    ("whitespace and empties",
     ["  datasketches/src/hll/sketch.rs  ", "", "   "],
     ["datasketches/src/hll/sketch.rs"], []),
]


def main():
    parse, resolve = load_helpers()
    fails = 0

    print("=== reply parsing ===")
    for label, raw, want_paths, want_cause in PARSE_CASES:
        paths, cause = parse(raw)
        ok = paths == want_paths
        if want_cause is None:
            ok = ok and cause is None
        else:
            ok = ok and cause is not None and want_cause in cause
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label:48} -> {paths} / {cause!r}")

    print("\n=== path resolution against a cargo workspace ===")
    for label, want, exp_chosen, exp_unmatched in RESOLVE_CASES:
        chosen, unmatched = resolve(want, SCOPE)
        ok = chosen == exp_chosen and unmatched == exp_unmatched
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label:48} -> {len(chosen)} chosen, "
              f"{len(unmatched)} unmatched")
        if not ok:
            print(f"       got      chosen={chosen} unmatched={unmatched}")
            print(f"       expected chosen={exp_chosen} unmatched={exp_unmatched}")

    print("\n=== the old implementation, for contrast ===")
    for label, raw, want_paths, _ in PARSE_CASES:
        m = re.search(r"\{[\s\S]*\}", raw or "")
        try:
            old = json.loads(m.group(0))["files"] if m else []
            note = "parsed"
        except Exception as e:
            old, note = [], type(e).__name__
        same = old == want_paths
        print(f"  {'same' if same else 'LOST'} {label:48} -> {note}")

    print("\nKey properties:")
    print("  - a complete object followed by prose parses; the greedy regex")
    print("    swallowed the prose and raised")
    print("  - a dropped crate prefix resolves onto the real scope path")
    print("  - an ambiguous file name is refused rather than guessed, so two")
    print("    crates sharing a file name cannot collapse into one")
    print("  - every failure returns a cause for the log, so a parse failure")
    print("    and a path mismatch are never again indistinguishable")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
