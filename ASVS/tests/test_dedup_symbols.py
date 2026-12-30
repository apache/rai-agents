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

"""Same-run duplicates reach the dedup model, and its failures are not silent.

The release-app 99599ab report kept two pairs that are one
defect each: FINDING-005/006 (mfa_enabled is a no-op) and FINDING-058/059
(print() in the LDAP path). Two things in cross-domain dedup could hide a
pair like that:

  1. grouping only on files and CWE: two findings about one flag that name
     different files (the model, the route reading it) and different CWEs
     were never compared, and "./x.py" and "x.py" were different files;
  2. the model call: a failure or an answer without JSON was swallowed
     (except: pass), so the group was never judged and nothing said so.

The findings below are shaped like those, not copied from the report.
"""

import asyncio
import json
import pathlib
import re
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SRC = (AGENTS / "asvs_consolidate.py").read_text()


def load_keys():
    a = SRC.index('        _SEV_RANK = {"critical": 4')
    end = "            return keys\n"
    b = SRC.index(end, SRC.index("        def dedup_keys(finding):")) + len(end)
    ns = {"re": re}
    exec(compile(textwrap.dedent(SRC[a:b]), "keys", "exec"), ns)
    return ns


def pairs(findings, ns):
    by = {}
    for f in findings:
        for k in ns["dedup_keys"](f):
            by.setdefault(k, []).append(f["id"])
    out = set()
    for g in by.values():
        for i in range(len(g)):
            for j in range(i + 1, len(g)):
                out.add(tuple(sorted((g[i], g[j]))))
    return out


F = [
    {"id": "005", "title": "mfa_enabled flag is never enforced", "cwe": "CWE-287",
     "affected_files": [{"file": "app/models/sql.py:88"}]},
    {"id": "006", "title": "MFA setting `mfa_enabled` has no effect on login", "cwe": "CWE-306",
     "affected_files": [{"file": "app/blueprints/auth.py"}]},
    {"id": "058", "title": "Sensitive data written with print() in LDAP lookup", "cwe": "CWE-532",
     "affected_files": [{"file": "./app/ldap.py"}]},
    {"id": "059", "title": "LDAP debugging output via print()", "cwe": "CWE-215",
     "affected_files": [{"file": "app/ldap.py#L40"}]},
    {"id": "070", "title": "Unrelated rate limit gap", "cwe": "CWE-770",
     "affected_files": [{"file": "app/routes/upload.py"}]},
    {"id": "071", "title": "Unrelated session timeout", "cwe": "CWE-613",
     "affected_files": [{"file": "app/session.py"}]},
]


def judge_block():
    a = SRC.index("            _xd_calls = _xd_failed = 0\n")
    end = "group(s) not judged\",\n                  flush=True)\n"
    b = SRC.index(end, a) + len(end)
    return "async def judge():\n" + textwrap.indent(textwrap.dedent(SRC[a:b]), "    ") \
        + "    return _xd_calls, _xd_failed\n"


def run_judge(answers):
    """Run the model pass over one pair with call_llm returning `answers`."""
    calls = []

    async def call_llm(**kw):
        calls.append(kw["parameters"])
        a = answers[min(len(calls), len(answers)) - 1]
        if isinstance(a, Exception):
            raise a
        return a, None

    merged = []
    f1 = {"_xd_domain": "auth", "_xd_idx": 0, "temp_id": "T1", "title": "a"}
    f2 = {"_xd_domain": "session", "_xd_idx": 0, "temp_id": "T2", "title": "b"}
    ns = {
        "json": json, "re": re, "call_llm": call_llm,
        "xd_llm_groups": {"sym:mfa_enabled": [f1, f2]}, "xd_removed": set(),
        "xd_merge_count": 0, "XD_DEDUP_PROMPT": "p",
        "merge_into": lambda k, d: merged.append((k["temp_id"], d["temp_id"])),
        "est_msg_tokens": lambda m, p, mo: 10, "MEDIUM_CONTEXT_WINDOW": 100000,
        "MEDIUM_PROMPT_LIMIT": 80000,
        "MEDIUM": {"provider": "x", "model": "y", "params": {"reasoning_effort": "high"}},
        "UTILITY_TIMEOUT": 5, "_stream_kw": lambda t: {},
        "parse_llm_json": json.loads,
    }
    src = "async def outer():\n    global xd_merge_count\n" + textwrap.indent(
        judge_block(), "    ") + "    return await judge()\n"
    src = src.replace("async def judge():\n", "async def judge():\n        global xd_merge_count\n", 1)
    exec(compile(src, "judge", "exec"), ns)
    counts = asyncio.run(ns["outer"]())
    return counts, merged, calls


def main():
    failures = []
    ns = load_keys()
    got = pairs(F, ns)
    for p in [("005", "006"), ("058", "059")]:
        if p not in got:
            failures.append(f"{p[0]} and {p[1]} are never compared")
    if ("070", "071") in got:
        failures.append("070 and 071 share nothing and were grouped")
    if ns["affected_paths"](F[2]) != ns["affected_paths"](F[3]):
        failures.append(f"./app/ldap.py and app/ldap.py#L40 are different paths: "
                        f"{ns['affected_paths'](F[2])} vs {ns['affected_paths'](F[3])}")
    if ns["title_symbols"]("Unbounded executor queue"):
        failures.append("plain words became symbols: "
                        f"{ns['title_symbols']('Unbounded executor queue')}")

    ok = '{"merges": [{"keep": "auth:T1", "absorb": ["session:T2"], "reason": "same"}]}'
    (n_calls, n_failed), merged, calls = run_judge([RuntimeError("502"), ok])
    if merged != [("T1", "T2")]:
        failures.append(f"a call that failed once was not retried: merged={merged}")
    if len(calls) != 2 or "reasoning_effort" in calls[1]:
        failures.append(f"the retry did not drop reasoning: {calls}")
    (n_calls, n_failed), merged, _ = run_judge(["thinking ran out", "still nothing"])
    if merged or n_failed != 1:
        failures.append(f"two answers without JSON were not counted as not judged "
                        f"(failed={n_failed}, merged={merged})")

    for f in failures:
        print("FAIL:", f)
    if failures:
        raise SystemExit(1)
    print("ok: symbol and path keys group the pairs; failed calls retry and are counted")


if __name__ == "__main__":
    main()
