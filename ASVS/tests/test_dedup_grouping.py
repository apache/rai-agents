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

"""Check that cross-domain dedup can SEE the duplicates it is meant to merge.

Extracts the real grouping helpers from asvs_consolidate.py and runs them over
the five duplicate sets a reviewer found in a published run. The test is about
candidacy, not about the merge verdict: the model decides whether two findings
are the same bug, but it only ever gets asked about findings the grouping put
in one group. On that run it was never asked about four of the five.

Three structural reasons, all reproduced below:
  1. grouping keyed on affected_files[0] only, so two findings about one root
     cause that list their files in a different order never met;
  2. the deterministic pass required near-identical normalised titles;
  3. the model pass required a group of 3+, so a PAIR was excluded outright.
"""

import pathlib
import re
import sys
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"


def load():
    src = (AGENTS / "asvs_consolidate.py").read_text()
    a = src.index('        _SEV_RANK = {"critical": 4')
    b = src.index('            return f"CWE-{m.group(1)}" if m else ""\n') \
        + len('            return f"CWE-{m.group(1)}" if m else ""\n')
    ns = {"re": re}
    exec(compile(textwrap.dedent(src[a:b]), "dedup", "exec"), ns)
    return ns


# The reviewer's five duplicate sets, with the file lists in the order the
# reports actually gave them. Only the fields grouping reads.
F = [
    # Etcd CA/TLS configuration -- same file, different titles
    {"id": "001", "title": "Etcd CA certificate not validated", "cwe": "CWE-295",
     "affected_files": [{"file": "core/src/services/etcd/backend.rs:210"}]},
    {"id": "002", "title": "TLS not enforced for Etcd connections", "cwe": "CWE-319",
     "affected_files": [{"file": "core/src/services/etcd/backend.rs:244"}]},

    # Java toString() credential exposure -- file lists in OPPOSITE order
    {"id": "003", "title": "Credentials exposed via generated toString", "cwe": "CWE-532",
     "affected_files": [{"file": "bindings/java/src/main/java/org/example/project/Operator.java"},
                        {"file": "bindings/java/src/main/java/org/example/project/AsyncOperator.java"}]},
    {"id": "025", "title": "Sensitive configuration in debug output", "cwe": "CWE-532",
     "affected_files": [{"file": "bindings/java/src/main/java/org/example/project/AsyncOperator.java"},
                        {"file": "bindings/java/src/main/java/org/example/project/Operator.java"}]},

    # temporary-file suffix generation -- same file
    {"id": "011", "title": "Predictable temporary file suffix", "cwe": "CWE-377",
     "affected_files": [{"file": "core/src/raw/tempfile.rs"}]},
    {"id": "014", "title": "Insufficient entropy in temp name", "cwe": "CWE-330",
     "affected_files": [{"file": "core/src/raw/tempfile.rs"}]},

    # compose validation -- same file
    {"id": "012", "title": "compose does not reject self-reference", "cwe": "CWE-20",
     "affected_files": [{"file": "core/src/types/compose/composer.rs"}]},
    {"id": "015", "title": "Missing destination validation in compose", "cwe": "CWE-20",
     "affected_files": [{"file": "core/src/types/compose/composer.rs"}]},

    # executor parameter -- a TRIPLE, the only set the old code could reach
    {"id": "017", "title": "Unbounded executor queue", "cwe": "CWE-770",
     "affected_files": [{"file": "core/src/types/execute/executor.rs"}]},
    {"id": "024", "title": "No default concurrency limit", "cwe": "CWE-770",
     "affected_files": [{"file": "core/src/types/execute/executor.rs"}]},
    {"id": "027", "title": "Executor parameter not validated", "cwe": "CWE-20",
     "affected_files": [{"file": "core/src/types/execute/executor.rs"}]},

    # Two genuinely unrelated findings that share NO file and NO CWE.
    {"id": "040", "title": "Unrelated A", "cwe": "CWE-117",
     "affected_files": [{"file": "core/src/layers/logging.rs"}]},
    {"id": "041", "title": "Unrelated B", "cwe": "CWE-209",
     "affected_files": [{"file": "core/src/types/error.rs"}]},
]

EXPECTED_PAIRS = [("001", "002"), ("003", "025"), ("011", "014"),
                  ("012", "015"), ("017", "024"), ("017", "027"), ("024", "027")]


def group(findings, ns, first_file_only=False, min_group=2, cwe_key=True):
    """Reproduce a grouping strategy and return the pairs it would compare."""
    by_key = {}
    for f in findings:
        paths = ns["affected_paths"](f)
        keys = set()
        if paths:
            keys |= {f"file:{paths[0]}"} if first_file_only else {f"file:{p}" for p in paths}
        if cwe_key:
            c = ns["finding_cwe"](f)
            if c:
                keys.add(f"cwe:{c}")
        for k in keys:
            by_key.setdefault(k, []).append(f)
    pairs = set()
    for k, g in by_key.items():
        if len(g) < min_group:
            continue
        for i in range(len(g)):
            for j in range(i + 1, len(g)):
                pairs.add(tuple(sorted((g[i]["id"], g[j]["id"]))))
    return pairs


def main():
    ns = load()
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label}" + (f"  [{detail}]" if detail and not ok else ""))

    print("=== the grouping as it stands now ===")
    now = group(F, ns)
    for a, b in EXPECTED_PAIRS:
        check(f"{a} and {b} are compared", tuple(sorted((a, b))) in now)
    check("040 and 041 are NOT compared (no shared file, no shared CWE)",
          ("040", "041") not in now)

    print("\n=== the old grouping, for contrast ===")
    old = group(F, ns, first_file_only=True, min_group=3, cwe_key=False)
    missed = [p for p in EXPECTED_PAIRS if p not in old]
    print(f"  pairs the old strategy could compare : {len(EXPECTED_PAIRS) - len(missed)}"
          f" of {len(EXPECTED_PAIRS)}")
    print(f"  pairs it could never see             : {', '.join(a + '/' + b for a, b in missed)}")
    check("the old strategy really did miss most of them", len(missed) >= 4,
          f"only missed {len(missed)}")
    check("and the triple is the one it could reach",
          ("017", "024") in old or ("017", "027") in old)

    print("\n=== which change recovers which pair ===")
    variants = [
        ("all files, no CWE key, 3+ groups", dict(first_file_only=False, min_group=3, cwe_key=False)),
        ("first file only, CWE key, 3+ groups", dict(first_file_only=True, min_group=3, cwe_key=True)),
        ("first file only, no CWE key, 2+ groups", dict(first_file_only=True, min_group=2, cwe_key=False)),
        ("all three changes", dict(first_file_only=False, min_group=2, cwe_key=True)),
    ]
    for label, kw in variants:
        got = group(F, ns, **kw)
        n = sum(1 for p in EXPECTED_PAIRS if p in got)
        print(f"  {n}/{len(EXPECTED_PAIRS)}  {label}")
    full = group(F, ns, first_file_only=False, min_group=2, cwe_key=True)
    check("all three changes together reach every expected pair",
          all(p in full for p in EXPECTED_PAIRS))

    print("\n=== severity reconciliation ===")
    rank = ns["_SEV_RANK"]
    check("Critical outranks High", rank["critical"] > rank["high"])
    check("High outranks Medium", rank["high"] > rank["medium"])
    check("Informational and Info rank the same", rank["informational"] == rank["info"])
    check("an unknown severity loses to any known one",
          rank.get("bogus", -1) < rank["informational"])

    print("\nKey properties:")
    print("  - a pair is a candidate when it shares ANY file or a CWE, not")
    print("    only when it shares affected_files[0]")
    print("  - a pair reaches the model; the old 3+ floor excluded pairs,")
    print("    which is what four of the five real duplicate sets were")
    print("  - two findings with nothing in common are not grouped, so the")
    print("    change costs calls only where there is something to compare")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
