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

"""No agent uses a module in run() before run() imports it.

Each agent's code lives inside `async def run(...)`, and several import
modules part-way down it (`import re`, `import json`). Python then treats
that name as local to run() everywhere in it, so a statement above the import
that uses the name raises UnboundLocalError, even if the module is also
imported at the top of the file. A section-heading regex moved above
asvs_bundle's `import re` did exactly that: every bundle would have failed
at startup, and the tests that slice blocks out of the file, and supply
their own `re`, all passed.

This walks each agent's run() and flags any use of a run()-local import that
executes before the import does. Nested functions are skipped (they run
later), comprehensions are not (they run where they stand).
"""

import ast
import pathlib

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
SKIP = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def run_def(tree):
    for node in tree.body:
        if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)) and node.name == "run":
            return node
    return None


def walk_own_scope(node):
    """Yield nodes executed in this scope, not inside nested defs."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, SKIP):
            continue
        yield child
        yield from walk_own_scope(child)


def problems(path):
    tree = ast.parse(path.read_text())
    run = run_def(tree)
    if run is None:
        return []
    first_import = {}
    for n in walk_own_scope(run):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                name = (a.asname or a.name).split(".")[0]
                first_import[name] = min(first_import.get(name, n.lineno), n.lineno)
    out = []
    for n in walk_own_scope(run):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in first_import:
            if n.lineno < first_import[n.id]:
                out.append(f"{path.name}:{n.lineno}: uses {n.id!r} before run() imports it "
                           f"(line {first_import[n.id]})")
    return out


def main():
    found = []
    for p in sorted(AGENTS.glob("*.py")):
        found += problems(p)
    for f in found:
        print("  FAIL " + f)
    print(f"  checked {len(list(AGENTS.glob('*.py')))} agents")
    print("\n" + ("ALL PASS" if not found else f"{len(found)} FAILURE(S)"))
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
