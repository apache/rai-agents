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

"""Only audit_guidance: namespaces are guidance.

supplementalData also carries code read beside the repo (deploy_config:,
a dependency's files:). The orchestrator passed all of it to the filter
as audit_guidance_namespaces, which loads them as curated guidance, and
metadata.yml listed deploy config as audit guidance.
"""

import pathlib
import re
import textwrap

SRC = (pathlib.Path(__file__).resolve().parent.parent / "agents" / "asvs_orchestrate.py").read_text()
SUP = "audit_guidance:rai-governor,deploy_config:rai-governor,files:example/weblib"


def filter_lines(supplemental_data):
    a = SRC.index("                filter_input_lines.append(f\"private_repo: {output_repo}\")")
    a = SRC.index("\n", a) + 1
    b = SRC.index("            if security_model_url:", a)
    lines = []
    exec(textwrap.dedent(SRC[a:b]), {"supplemental_data": supplemental_data,
                                     "filter_input_lines": lines})
    return lines


def test_filter_gets_only_guidance():
    assert filter_lines(SUP) == ["audit_guidance_namespaces: audit_guidance:rai-governor"]
    assert filter_lines("deploy_config:rai-governor") == []
    assert filter_lines("") == []


def test_metadata_separates_guidance_from_code():
    block = SRC[SRC.index("def _yml_line(k, v):"):SRC.index('"audit_guidance_supplied"')]
    assert not re.search(r'"audit_guidance_namespaces",\s*\("\[" \+ supplemental_data', block)
    a = SRC.index("                        _sup = [")
    b = SRC.index("                        meta_lines = [", a)
    env = {"supplemental_data": SUP}
    exec(textwrap.dedent(SRC[a:b]), env)
    assert env["_sup_guidance"] == ["audit_guidance:rai-governor"]
    assert env["_sup_code"] == ["deploy_config:rai-governor", "files:example/weblib"]
    assert '"supplemental_code_namespaces"' in SRC


if __name__ == "__main__":
    test_filter_gets_only_guidance()
    test_metadata_separates_guidance_from_code()
    print("ok")
