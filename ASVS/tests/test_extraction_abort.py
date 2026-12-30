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

"""Consolidation stops when most reports could not be extracted.

Run gateway@9445a24 (2026-11-09) lost 205 of 210 extractions while its
model was missing from llmao, retried at once into the same outage, and
published a report with 2 findings. Consolidation now waits between retry
rounds and, if more than half of ten or more reports are still unread,
stops instead of publishing.
"""

import pathlib
import re
import sys
import textwrap

SRC = (pathlib.Path(__file__).resolve().parent.parent / "agents" / "asvs_consolidate.py").read_text()

fails = 0


def check(name, ok, detail=""):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


def load():
    try:
        a = SRC.index("        EXTRACT_RETRY_WAITS = ")
    except ValueError:
        return None
    end = "            return None\n"
    b = SRC.index(end, SRC.index("def extraction_failure_verdict(")) + len(end)
    ns = {}
    exec(compile(textwrap.dedent(SRC[a:b]), "verdict", "exec"), ns)
    return ns


def main():
    ns = load()
    check("consolidate has a stop rule for lost extractions", ns is not None)
    if ns is None:
        print(f"{fails} failure(s)")
        return 1
    v = ns["extraction_failure_verdict"]
    check("205 of 210 lost stops the run", v(210, 205) and "205 of 210" in v(210, 205))
    check("half lost does not", v(210, 105) is None)
    check("a few lost does not", v(210, 6) is None)
    check("a small run with most lost stops too", v(9, 9) is not None and v(4, 3) is not None)
    check("a small run with one lost does not", v(9, 1) is None)
    check("no reports, nothing to decide", v(0, 0) is None)
    check("the retries wait longer each round",
          list(ns["EXTRACT_RETRY_WAITS"]) == sorted(ns["EXTRACT_RETRY_WAITS"]) and ns["EXTRACT_RETRY_WAITS"][0] > 0)

    loop = SRC.index("for _round, _wait in enumerate(EXTRACT_RETRY_WAITS")
    stop = SRC.index("_lost = extraction_failure_verdict(len(reports), len(extraction_errors))")
    phase = SRC.index("# PHASE 2.5: Enrich with ASVS requirement context")
    check("it waits before each retry round", "await asyncio.sleep(_wait)" in SRC[loop:stop])
    check("it decides after the retries and before any merging", loop < stop < phase)
    check("stopping raises, so the run reports Error and pushes nothing",
          re.search(r"if _lost:\s+raise RuntimeError\(_lost\)", SRC[stop:phase]) is not None)
    print("ok" if not fails else f"{fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
