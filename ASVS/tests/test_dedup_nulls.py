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

"""Cross-domain dedup survives fields a model returned as null.

Run gateway@9445a24 (2026-11-10) lost its whole consolidation at
PHASE 3.5: one finding had "title": null, and norm_title(finding.get("title",
"")) got None, because .get's default applies only to a missing key.
"""

import pathlib
import re
import sys
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"


def load():
    src = (AGENTS / "asvs_consolidate.py").read_text()
    a = src.index('        _SEV_RANK = {"critical": 4')
    end = "            return t\n"
    b = src.index(end, src.index("        def norm_title(t):")) + len(end)
    ns = {"re": re}
    exec(compile(textwrap.dedent(src[a:b]), "dedup", "exec"), ns)
    return ns


def main():
    ns = load()
    failures = []
    try:
        if ns["norm_title"](None) != "":
            failures.append("norm_title(None) is not ''")
    except Exception as e:
        failures.append(f"norm_title(None) raised {type(e).__name__}: {e}")
    paths = ns["affected_paths"]({"affected_files": [{"file": None}, {"file": "a.py:3"}]})
    if paths != ["a.py"]:
        failures.append(f"affected_paths with a null file gave {paths}, not ['a.py']")
    if ns["norm_title"]("HIGH: Completely open Redirect!") != "open redirect":
        failures.append("norm_title no longer normalises")
    for f in failures:
        print("FAIL:", f)
    print("ok" if not failures else f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
