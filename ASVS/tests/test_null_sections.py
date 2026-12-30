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

"""Consolidation survives a null ASVS section or level on a finding.

The weblib run lost its consolidation after
85 minutes: a finding carried None in asvs_sections, and the executive
summary's ", ".join(f.get("asvs_sections", [])) raised TypeError. The
clean-up runs after cross-domain dedup, so merged findings are covered too.
"""

import pathlib
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"


def cleanup_block():
    src = (AGENTS / "asvs_consolidate.py").read_text()
    a = src.index("        if xd_removed:\n", src.index("PHASE 3.5"))
    b = src.index("        total_after_xd = ", a)
    return textwrap.dedent(src[a:b])


def main():
    domain_consolidated = {
        "auth": {"consolidated_findings": [
            {"title": "a", "asvs_sections": ["6.2.1", None, ""], "asvs_levels": [None, "L1"]},
            {"title": "b"},
        ]},
    }
    ns = {"domain_consolidated": domain_consolidated, "xd_removed": set()}
    exec(compile(cleanup_block(), "cleanup", "exec"), ns)
    failures = []
    for f in domain_consolidated["auth"]["consolidated_findings"]:
        try:
            # The executive summary's join, verbatim.
            ", ".join(f.get("asvs_sections", []))
            ", ".join(f.get("asvs_levels", []))
        except TypeError as e:
            failures.append(f"{f['title']}: join raised {e}")
    f0 = domain_consolidated["auth"]["consolidated_findings"][0]
    if f0.get("asvs_sections") != ["6.2.1"]:
        failures.append(f"asvs_sections became {f0.get('asvs_sections')}, not ['6.2.1']")
    if "asvs_sections" in domain_consolidated["auth"]["consolidated_findings"][1]:
        failures.append("a finding with no asvs_sections gained one")
    for x in failures:
        print("FAIL:", x)
    if failures:
        raise SystemExit(1)
    print("ok: null sections and levels are dropped before any join")


if __name__ == "__main__":
    main()
