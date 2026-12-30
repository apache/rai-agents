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

"""Consolidation's extraction parser (_extract_finding_json) on near-JSON.

On the 2026-11-06 webapp run, gemma4-26b's extraction for 15.3.3
began with a well-formed object and still logged "no JSON found": strict
json.loads rejects backslashes like \\d in regex remediation text, raw
newlines and tabs inside strings, and unescaped quotes inside strings, and
each of those dropped the section's findings from the report. The parser now
repairs those and, when it still can't, says why instead of quoting the
response's opening characters.

The helpers are extracted from asvs_consolidate.py and run as they are there.
"""

import json
import pathlib
import re
import textwrap

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "agents"
SRC = (SRC_DIR / "asvs_consolidate.py").read_text()


def load():
    a = SRC.index("        def _extract_finding_json(model_output):")
    b = SRC.index("        import base64", a)
    ns = {"re": re, "json": json}
    exec(textwrap.dedent(SRC[a:b]), ns)
    return ns


fails = 0


def check(name, ok, detail=""):
    global fails
    print(("  ok   " if ok else "  FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


def main():
    ns = load()
    parse, problem = ns["_extract_finding_json"], ns["_json_problem"]
    base = ('{"source_report": "15.3.3.md", "asvs_section": "15.3.3", "asvs_status": "Fail", '
            '"findings": [{"finding_id": "ASVS-1533-MED-001", "severity": "Medium", '
            '"recommended_remediation": %s}]}')

    def finding(out):
        return (out or {}).get("findings", [{}])[0].get("recommended_remediation")

    print("--- parsed as before ---")
    check("clean JSON", finding(parse(base % json.dumps("use x"))) == "use x")
    check("fenced, with prose around it",
          finding(parse("Here it is:\n```json\n" + base % '"x"' + "\n```\nDone.")) == "x")
    check("trailing comma", parse((base % '"x"').replace("]}", "],}")) is not None)

    print("--- repaired ---")
    out = parse(base % '"validate with /^\\d+$/ and escape \\. too"')
    check("regex backslashes", finding(out) == "validate with /^\\d+$/ and escape \\. too",
          repr(finding(out)))
    check("raw newline in a string", finding(parse(base % '"line one\nline two"')) == "line one\nline two")
    check("raw tab in a string", finding(parse(base % '"a\tb"')) == "a\tb")
    out = parse(base % '"set the "secure" flag"')
    check("unescaped inner quotes", finding(out) == 'set the "secure" flag', repr(finding(out)))
    out = parse(base % '"keep \\"this\\" and \\n and \\u00e9"')
    check("valid escapes left alone", finding(out) == 'keep "this" and \n and é', repr(finding(out)))
    check("the whole object, not a nested finding",
          (parse(base % '"a\\d"') or {}).get("source_report") == "15.3.3.md")

    print("--- not repairable, and the warning says why ---")
    cut = (base % '"x"')[:-25]
    check("cut off: no result", parse(cut) is None)
    check("cut off: says so", problem(cut).startswith("cut off"), problem(cut))
    cut_mid_string = (base % '"the remediation is to bind the sort field"')[:-30]
    check("cut off inside a string: says so", problem(cut_mid_string).startswith("cut off"),
          problem(cut_mid_string))
    check("empty: says so", problem("") == "empty response")
    check("no JSON at all: says so", problem("I could not find any findings.").startswith("no '{'"))
    check("JSON without the keys: says so",
          parse('{"foo": 1}') is None and "extraction keys" in problem('{"foo": 1}'))

    print("--- the relevance filter repairs the same way ---")
    filt = (SRC_DIR / "asvs_relevance_filter.py").read_text()
    def block(src):
        a = src.index("        def _repair_json_text(text):")
        return src[a:src.index("\n        def ", a + 10)]
    check("filter's _repair_json_text matches consolidate's", block(filt) == block(SRC))

    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
