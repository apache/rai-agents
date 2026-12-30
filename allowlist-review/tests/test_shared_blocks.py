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

"""The structure the pipeline promises.

Helpers have to live inside run(), so some are copied between agents; the
copies must not drift. And the claim that nothing here can approve, merge or
comment is checked against the source: only the push agent writes.
"""

import ast
import pathlib
import re

from fake_runtime import AGENTS, ROOT, check, done


def block(src, name):
    m = re.search(rf"(?ms)^ *# --- {name} \(shared.*?# --- end {name} ---$", src)
    return m.group(0) if m else None


def main():
    src = {p.stem: p.read_text() for p in sorted(AGENTS.glob("*.py"))}
    for name, least in (("github", 5), ("model", 2)):
        got = {k: block(s, name) for k, s in src.items() if block(s, name)}
        check(f"{len(got)} copies of the {name} helper are identical", len(got) >= least and len(set(got.values())) == 1, list(got))

    text = (ROOT / "pipeline.yaml").read_text()
    names = re.findall(r"(?m)^- name: (\S+)", text)
    check("pipeline.yaml lists every agent", sorted(names) == sorted(src), names)
    calls = re.findall(r"(?m)^  - (allowlist_\S+)", text)
    used = set(re.findall(r'"(allowlist_(?:fetch|check|analyze|draft|plan|render|push|send)\w+)"', src["allowlist_orchestrate"]))
    check("calls: matches what the orchestrator calls", set(calls) == used, set(calls) ^ used)

    for k, s in src.items():
        if k == "allowlist_push_github":
            continue
        writes = re.findall(r"client\.(?:put|patch|delete|post)\(|method=\"(?!GET|POST)\w+\"", s)
        posts = re.findall(r"_gh\(client, \"([^\"]+)\"[^)]*method=\"POST\"", s)
        check(f"{k} has no GitHub write", not writes and set(posts) <= {"/graphql"}, (writes, posts))
    check("the only GraphQL agents send is a query",
          "mutation" not in src["allowlist_fetch_queue"] and "graphql" not in "".join(
              re.findall(r"_gh\([^)]*\)", "".join(s for k, s in src.items() if k != "allowlist_fetch_queue"))))

    env = dict(ln.split("=", 1) for ln in (AGENTS / "env" / "allowlist_orchestrate.env").read_text().splitlines() if "=" in ln)
    for t in ("HEAVY", "MEDIUM"):
        for x in ("PROVIDER", "MODEL", "MAX_TOKENS", "REASONING", "TEMPERATURE", "TIMEOUT"):
            check(f"env sets ALLOWLIST_{t}_{x}", env.get(f"ALLOWLIST_{t}_{x}"))
    for k, s in src.items():
        body = [n for n in ast.parse(s).body if not isinstance(n, (ast.Import, ast.ImportFrom, ast.AsyncFunctionDef))]
        check(f"{k} keeps everything inside run()", not body)
    done()


if __name__ == "__main__":
    main()
