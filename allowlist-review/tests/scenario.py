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

"""A small allow-list repository and one upstream action, as real git repos."""

import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import fake_runtime as F  # noqa: E402

INFRA = "apache/infrastructure-actions"
COMPOSITE = ".github/actions/for-dependabot-triggered-reviews/action.yml"
SKILL = """# Analyze
### 3. Classify each finding
| Case | Shape |
|---|---|
| **A** | pipe-to-shell |
| **B** | unverified download |
### 4. Look up
## Recent precedents
| PR | Finding | Case | Outcome |
|---|---|---|---|
| #1 | `acme/tool` downloads unchecked | B | see acme/tool#9 |
"""
ENTRY = "name: t\nruns:\n  using: composite\n  steps:\n    - run: ./run.sh\n      shell: bash\n"


def commit(d, files, msg="c", tag=None, branch=None, start=None):
    if branch:
        F.git(d, "checkout", "-q", "-B", branch, start or "HEAD")
    for p, t in files.items():
        f = pathlib.Path(d, p)
        if t is None:
            f.unlink()
            continue
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(t if isinstance(t, bytes) else t.encode())
    F.git(d, "add", "-A")
    F.git(d, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", msg)
    if tag:
        F.git(d, "tag", "-f", tag)
    return F.git(d, "rev-parse", "HEAD").strip()


def repo():
    d = tempfile.mkdtemp()
    subprocess.run(["git", "init", "-q", "-b", "main", d], check=True)
    return d


def composite(uses):
    return "runs:\n  using: composite\n  steps:\n" + "".join(f"    - uses: {n}@{s}  # {t}\n      if: false\n" for n, s, t in uses)


def rows(sha, name, items):
    """One verifier summary table, in the shape of fixtures/verify_log.txt."""
    out = ["\u2500" * 20 + " Verification Summary " + "\u2500" * 20, f"   {name}@{sha[:12]}   "]
    return out + [f"\u2502 {c} \u2502 {i} \u2502 {d} \u2502" for c, i, d in items] + ["\u2514\u2500\u2518"]


def verify_log(n, refs, items=(("JS build verification", "\u2713", "ok"),)):
    out = [f"  Extracted action reference from PR #{n}: {a}@{s}" for a, s in refs]
    for a, s in refs:
        out += rows(s, a, items)
    return "\n".join("2026-12-16T13:20:00.1Z " + x for x in out)


class World:
    """acme/tool v1 is approved; bump(files) makes v2 and the PR for it."""

    def __init__(self, v1=None, llm=F.clean_llm, entry=ENTRY):
        F.load_env()
        self.up, self.infra = repo(), repo()
        self.v1 = commit(self.up, v1 or {"action.yml": entry, "run.sh": "echo one\n", "README.md": "hi\n"}, tag="v1")
        self.actions = f"# header\nacme/tool:\n  {self.v1}:\n    tag: v1\nwild/card:\n  '*':\n    keep: true\n"
        commit(self.infra, {"actions.yml": self.actions, COMPOSITE: composite([("acme/tool", self.v1, "v1")]),
                            "approved_patterns.yml": f"- acme/tool@{self.v1}\n- wild/card@*\n",
                            "utils/verify.py": "x\n", "uv.lock": "a\n", ".github/workflows/ci.yml": "x\n",
                            ".agents/skills/analyze-action-pr/SKILL.md": SKILL})
        self.gh = F.GitHub({INFRA: {"dir": self.infra}, "acme/tool": {"dir": self.up, "releases": {}},
                            "private/out": {"dir": self.infra, "meta": {"private": True, "permissions": {"push": True}}}})
        self.rt = F.Runtime(self.gh, llm)

    def bump(self, files, n=10, tag="v2", log=True, pin=None, extra=None, items=None, author="dependabot", **kw):
        v2 = commit(self.up, files, tag=tag)
        self.v2 = pin or v2
        commit(self.infra, {COMPOSITE: composite([("acme/tool", self.v2, tag)]), **(extra or {})}, branch=f"pr{n}", start="main")
        F.git(self.infra, "checkout", "-q", "main")
        text = verify_log(n, [("acme/tool", self.v2)], **({"items": items} if items else {})) if log is True else log
        self.gh.add_pr(n, f"pr{n}", "bump acme/tool from 1 to 2", author=author, log=text, **kw)
        return self

    def pr(self, n, files, **kw):
        commit(self.infra, files, branch=f"pr{n}", start="main")
        F.git(self.infra, "checkout", "-q", "main")
        self.gh.add_pr(n, f"pr{n}", **kw)
        return self

    def analyze(self, n=10, **kw):
        q = self.rt.ask("allowlist_fetch_queue", repo=INFRA, token="t", run_id="r", settle_waits=[0])
        self.queue = q
        rec = json.loads(self.rt.store.ns[q["namespace"]][f"pr-{n}"])
        cases = re.search(r"(?ms)^### 3.*?(?=^### )", SKILL).group(0)
        return self.rt.ask("allowlist_analyze_pr", repo=INFRA, token="t", base_sha=q["base_sha"], pr=rec,
                           skill={"sha": "s", "cases": cases, "precedents": ["| #1 | acme/tool |"]}, **kw)

    def orchestrate(self, **kw):
        return self.rt.run("allowlist_orchestrate", {"sourceToken": "source-token-1", "outputRepo": "private/out",
                                                     "outputToken": "output-token-2", **kw})
