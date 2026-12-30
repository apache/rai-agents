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

"""The orchestrator checks it can push to outputRepo before it audits.

One run was told to push to
apache/tooling-runbook, without the s. It audited for five hours, then every
push got 404 and nothing was published. _output_repo_problem is extracted
from asvs_orchestrate.py and run against a fake GitHub.
"""

import asyncio
import pathlib
import sys
import textwrap

SRC = (pathlib.Path(__file__).resolve().parent.parent / "agents" / "asvs_orchestrate.py").read_text()

fails = 0


def check(name, ok, detail=""):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


class Resp:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body or {}

    def json(self):
        return self._body


class GitHub:
    def __init__(self, repos):
        self.repos = repos
        self.asked = []

    async def get(self, url, headers=None):
        self.asked.append((url, headers.get("Authorization")))
        repo = url.split("/repos/", 1)[1]
        if repo not in self.repos:
            return Resp(404, {"message": "Not Found"})
        return Resp(200, {"full_name": repo, "permissions": self.repos[repo]})


def load():
    try:
        a = SRC.index("        async def _output_repo_problem(")
    except ValueError:
        return None
    b = SRC.index("        def _estimate_loc_from_namespace(")
    ns = {}
    exec(compile(textwrap.dedent(SRC[a:b]), "check", "exec"), ns)
    return ns["_output_repo_problem"]


def main():
    fn = load()
    check("the orchestrator has an output repository check", fn is not None)
    if fn is None:
        return 1
    gh = GitHub({"example/scan-reports": {"push": True, "pull": True},
                 "apache/read-only": {"push": False, "pull": True}})
    run = lambda repo, token="t": asyncio.run(fn(gh, repo, token))

    check("a repository it can push to passes", run("example/scan-reports") is None)
    typo = run("apache/tooling-runbook")
    check("a typo is caught before the audit", typo and "does not exist" in typo, typo)
    ro = run("apache/read-only")
    check("a read-only token is caught", ro and "not push" in ro, ro)
    none = run("example/scan-reports", "")
    check("no token is caught", none and "no outputToken" in none, none)
    check("no outputRepo is nothing to check", run("") is None)
    check("the token is sent", gh.asked[0][1] == "Bearer t")
    check("it checks the token the pushes use",
          "_output_repo_problem(http_client, output_repo, output_token)" in SRC
          and "push_token = output_token" in SRC)

    a = SRC.index("# ---- Output repository, before any audit work")
    check("it runs before the memory check and the audit",
          a < SRC.index("# ---- Memory (ISSUE-033)") < SRC.index("# Step 1: Download source code"), "order")
    print("ok" if not fails else f"{fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
