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

"""Print SKILLS.md: what the agent says about every Magpie skill at one version.

Nothing here knows a skill's name. It runs the agent with skill "list", using
the settings in agents/env/magpie_skill.env, and prints the answer.

    python3 tools/make_skills_md.py [--ref main] > SKILLS.md
    python3 tools/make_skills_md.py --workload    # the skill input's choices and exclusions, as JSON
    python3 tools/make_skills_md.py --clone ../magpie   # read a local clone, not GitHub

The table says "in part" for skills whose programs this machine can't run
(no Python 3.14); set MAGPIE_PYTHON to describe a server that can.
"""
import argparse
import asyncio
import contextlib
import json
import os
import pathlib
import re
import subprocess
import sys

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser()
ap.add_argument("--ref", default="main")
ap.add_argument("--clone")
ap.add_argument("--workload", action="store_true")
args = ap.parse_args()

for line in (ROOT / "agents" / "env" / "magpie_skill.env").read_text().splitlines():
    if "=" in line and not line.lstrip().startswith("#"):
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def local(clone):
    """GitHub's answers for the three things a listing asks, from a clone."""
    def git(*a, text=True):
        r = subprocess.run(["git", "-C", clone, *a], capture_output=True, text=text)
        return r.stdout if r.returncode == 0 else None

    def answer(r):
        p = r.url.path
        m = re.search(r"/git/ref/(heads|tags)/(.+)$", p)
        if m:
            s = git("rev-parse", "--verify", "-q", f"refs/{'remotes/origin' if m[1] == 'heads' else 'tags'}/{m[2]}^{{commit}}")
            return httpx.Response(200, json={"ref": f"refs/{m[1]}/{m[2]}", "object": {"type": "commit", "sha": s.strip()}}) if s else httpx.Response(404)
        m = re.search(r"/git/trees/(\w+)$", p)
        if m:
            rows = [line.split("\t", 1) for line in git("ls-tree", "-r", "-t", m[1]).splitlines()]
            return httpx.Response(200, json={"truncated": False, "tree": [
                {"mode": a.split()[0], "type": a.split()[1], "sha": a.split()[2], "path": b} for a, b in rows]})
        m = re.search(r"/tar\.gz/(\w+)$", p)
        if m:
            return httpx.Response(200, content=git("archive", "--format=tar.gz", f"--prefix=magpie-{m[1][:7]}/", m[1], text=False))
        return httpx.Response(404)
    return httpx.MockTransport(answer)


if args.clone:
    real = httpx.AsyncClient
    httpx.AsyncClient = lambda **k: real(transport=local(args.clone), **k)
scope = {}
exec(compile((ROOT / "agents" / "magpie_skill.py").read_text(), "magpie_skill.py", "exec"), scope)
with contextlib.redirect_stdout(sys.stderr):   # the agent logs to stdout
    out = asyncio.run(scope["run"]({"skill": "list", "ref": args.ref, "githubToken": os.environ.get("GITHUB_TOKEN", "")}, None))
if out["status"] != "list":
    raise SystemExit(out["outputText"])

if args.workload:
    held = sorted(t["name"] for t in out["table"] if not t["runs"])
    # Patterns for the held families' names, so their new skills stay out of the dropdown too.
    patterns = ["security-*", "setup*", "release-*", "pairing-*"]
    print(json.dumps({"choices": out["skills"], "choicesExclude": patterns + [
        n for n in held if not any(re.fullmatch(p.replace("*", ".*"), n) for p in patterns)]}))
else:
    title, rest = out["outputText"].split("\n", 1)
    print(f"{title}\n\nA snapshot, made by `tools/make_skills_md.py` from Magpie at commit "
          f"`{out['source']['commit']}` and the settings in `agents/env/magpie_skill.env`. Nothing in it is typed by hand, "
          "and the agent doesn't read it: it works the same answer out again on every run, for whichever version the run uses. "
          "Run the agent with skill `list` for the answer on your server.\n" + rest.rstrip() + "\n")
