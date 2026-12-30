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

"""The patch step finds files in the dependency code audited alongside.

On release-app 99599ab all 19 "reported files not found"
findings were in code outside the main repo's own namespace (src/weblib/... came in
through supplementalData). The patch step only looked in the audited repo,
so those findings were never patched or disputed. It now also reads the
files: namespaces the orchestrator passes as extra_source_namespaces, and
writes their diffs relative to their own repository.
"""

import json
import pathlib
import re
import textwrap

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SRC = (AGENTS / "asvs_propose_patches.py").read_text()


class NS:
    def __init__(self, files):
        self.files = files

    def list_keys(self):
        return list(self.files)

    def get_many(self, keys):
        return {k: self.files[k] for k in keys if k in self.files}


class Store:
    def __init__(self, spaces):
        self.spaces = spaces

    def use_namespace(self, name):
        return self.spaces.setdefault(name, NS({}))


def load(spaces, extra):
    starts = [i for i in (SRC.find("        # The audited source, plus the dependency code"),
                          SRC.find("        src_ns = data_store.use_namespace(source_namespace)"))
              if i >= 0]
    a = min(starts)
    b = SRC.index('        cmp_by_id = {a.get("finding_id"): a', a)
    r0 = SRC.index("        def _resolve(p):")
    r1 = SRC.index("        _LOC = re.compile(", r0)
    d0 = SRC.index("        def _dpath(p):")
    d1 = SRC.index("        def _render_file(", d0)
    body = SRC[a:b] + SRC[r0:r1] + SRC[d0:d1]
    code = ("def setup():\n" + textwrap.indent(textwrap.dedent(body), "    ")
            + "    return locals()\n")
    ns = {"json": json, "re": re, "data_store": Store(spaces),
          "source_namespace": "files:example/release-app",
          "extra_source_namespaces": extra, "path_prefix": ""}
    exec(compile(code, "sources", "exec"), ns)
    return ns["setup"]()


def main():
    spaces = {
        "files:example/release-app": NS({"app/web.py": "w", "README.md": "app"}),
        "files:example/weblib": NS({"src/weblib/auth.py": "a",
                                                    "README.md": "weblib"}),
    }
    failures = []
    env = load(spaces, ["files:example/weblib"])
    r = env["_resolve"]("src/weblib/auth.py")
    if r != "src/weblib/auth.py":
        failures.append(f"src/weblib/auth.py resolved to {r!r}")
    else:
        if env["_load"]([r]).get(r) != "a":
            failures.append("the dependency file could not be read")
        if env["_dpath"](r) != "src/weblib/auth.py":
            failures.append(f"diff path {env['_dpath'](r)!r}")
        if "_repo_of" not in env or env["_repo_of"](r) != "example/weblib":
            failures.append("the patch cannot say which repository the file is in")
    if env["_resolve"]("auth.py") != "src/weblib/auth.py":
        failures.append("a unique basename in the dependency did not resolve")
    if env["_load"](["README.md"]).get("README.md") != "app":
        failures.append("a key in both namespaces did not keep the audited repo's file")
    if env["_resolve"]("app/web.py") != "app/web.py":
        failures.append("the audited repo's own files stopped resolving")

    for f in failures:
        print("FAIL:", f)
    if failures:
        raise SystemExit(1)
    print("ok: dependency files resolve, load and diff against their own repository")


if __name__ == "__main__":
    main()
