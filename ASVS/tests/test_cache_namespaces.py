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

"""The audit agents add a bounded number of data-store namespaces.

- The inventory cache is one namespace keyed by the file-set hash. A
  namespace per hash added one for every new file set: 3,060 of the
  store's 3,948 namespaces were inventory caches.
- Nothing writes the bare audit-reports namespace: nothing read it, and
  it had grown to 12,510 records. Runs' reports live in
  audit-reports:<output directory>.
"""

import ast
import pathlib

AGENTS = pathlib.Path(__file__).resolve().parent.parent / "agents"
FILES = ("asvs_audit.py", "asvs_bundle.py")


def namespace_args(name):
    tree = ast.parse((AGENTS / name).read_text())
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "use_namespace" and node.args):
            yield node.args[0]


def test_inventory_cache_is_one_namespace():
    for name in FILES:
        args = [a for a in namespace_args(name) if "inventory" in ast.unparse(a)]
        assert args, name
        for a in args:
            assert isinstance(a, ast.Constant), f"{name}: {ast.unparse(a)}"
            assert a.value == "audit-cache:inventory:v2"


def test_nothing_writes_bare_audit_reports():
    for name in FILES:
        bare = [a for a in namespace_args(name)
                if isinstance(a, ast.Constant) and a.value == "audit-reports"]
        assert not bare, name


if __name__ == "__main__":
    test_inventory_cache_is_one_namespace()
    test_nothing_writes_bare_audit_reports()
    print("ok")
