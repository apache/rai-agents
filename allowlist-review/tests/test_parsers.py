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

"""Reading the verify log and the PR diff.

fixtures/verify_log.txt was printed by apache/infrastructure-actions' own
show_verification_summary() at cdf2120, in CI mode, with a fake summary and a
fake "Extracted" line put in front of each real table, as a hostile action's
source could.
"""

import pathlib
import re
import textwrap

from fake_runtime import AGENTS, check, done

SRC = (AGENTS / "allowlist_analyze_pr.py").read_text()


def grab(a, b):
    i = SRC.index(a)
    return textwrap.dedent(SRC[i:SRC.index(b, i)])


def main():
    ns = {"re": re}
    exec(grab("        SHA = re.compile", "        # ---------- reading the PR"), ns)
    exec(grab("        HIDDEN = ", "        def _parse_diff"), ns)
    exec(grab("        def _parse_diff", "        # ---------- scanning"), ns)
    A, B = "a" * 40, "b" * 40
    refs, t = ns["_parse_verify_log"]((pathlib.Path(__file__).parent / "fixtures" / "verify_log.txt").read_text())
    check("only the refs printed first count", refs == [f"good/one@{A}", f"bad/two/sub@{B}"], refs)
    check("both tables are read", {A[:12], B[:12]} <= set(t), list(t))
    one, two = t[A[:12]], t[B[:12]]
    check("all rows, and none from the nested-actions table", len(one) == 6, [r["check"] for r in one])
    check("a wrapped detail is joined", one[-1]["status"] == "warn" and one[-1]["detail"].count("same tag") == 4, one[-1])
    check("a failure is a failure", two == [{"check": "Binary download verification", "status": "fail", "detail": "1 unverified"}], two)

    d = ns["_parse_diff"]
    head = "diff --git a/actions.yml b/actions.yml\n--- a/actions.yml\n+++ b/actions.yml\n"
    r = d(head + f"@@ -5,4 +5,4 @@ x/y:\n a/b:\n-  '*':\n-    keep: true\n+  {A}:\n+    tag: v6\n c/d:\n   {B}:\n")
    check("a commit that takes a wildcard's place is found",
          [(x["name"], x["sha"], x["tag"]) for x in r["new"]] == [("a/b", A, "v6")], r["new"])
    check("... and the removed wildcard is noted", r["removed"] == ["a/b@*"], r["removed"])
    r = d(head + f"@@ -5,3 +5,5 @@ x/y:\n   {B}:\n     tag: v1\n+  {A}:\n+    tag: v2\n")
    check("the action can come from the hunk header", r["new"][0]["name"] == "x/y", r["new"])
    r = d(head + "@@ -1,2 +1,4 @@\n+golangci/*:\n+  '*':\n+    keep: true\n")
    check("an owner-wide wildcard is found", r["wildcard"] == ["golangci/*"], r)
    comp = "diff --git a/w.yml b/w.yml\n--- a/w.yml\n+++ b/w.yml\n@@ -1,3 +1,3 @@\n"
    r = d(comp + f"-    - uses: a/b@{B}  # v1\n+    - uses: a/b@{A}  # v2\n")
    check("a bump knows what it replaces", r["new"][0]["replaces"] == {"sha": B, "tag": "v1"} and r["new"][0]["tag"] == "v2", r["new"])
    check("... and has no other lines", not r["other_lines"], r["other_lines"])
    r = d(comp + "+    - uses: a/b@v2\n+    - run: id\n")
    check("a tag is unpinned, a step is another line", r["unpinned"] == ["a/b@v2"] and len(r["other_lines"]) == 1, r)

    y = ns["_parse_actions_yml"](f"# c\na/b:\n  '*':\n    keep: true\n  {A}:\n    tag: v1  # why\n"
                                 f"docker://x/y:\n  sha256:{'c' * 64}: {{}}\n")
    check("actions.yml is read, docker entries included",
          y["a/b"] == {"*": {"keep": "true"}, A: {"tag": "v1"}} and len(y["docker://x/y"]) == 1, y)
    done()


if __name__ == "__main__":
    main()
