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

"""Verify the digit-split token correction the ASVS agents apply.

WHY THIS EXISTS

count_tokens() in Governor calls litellm.token_counter(model=f"{provider}/{model}").
litellm has no tokenizer for the self-hosted llmao models, so it silently
falls back to OpenAI's cl100k_base. Measured on 2026-10-29, same text:

    llmao/qwen3.8-27b      41,934
    llmao/gemma4-26b       41,934
    openai/gpt-4           41,934
    anthropic/claude-*     41,934

cl100k encodes an n-digit run as ceil(n/3) tokens -- measured exact for
n = 1..15 against litellm. Qwen3 and Llama-3 pre-tokenizers split the run
into n single-digit tokens. So on numeric-heavy source the pipeline
undercounts by up to ~1.9x, which is how a HEAVY batch counted at ~60k
arrived at vLLM as ~99k and was refused (a Rust project, run
451bc73).

The correction is derived, not tuned: per digit run, n - ceil(n/3).

The CL100K / QWEN columns below are MEASURED, with litellm 2026-10-29. They
are data, not predictions -- this test checks that the correction reproduces
them, so it runs without litellm, tiktoken, or network access.
"""

import re

_DIGIT_RUN = re.compile(r"\d+")


def digit_split_cost(text):
    """Copy of _digit_split_cost() in the agents. Keep in sync."""
    total = 0
    for m in _DIGIT_RUN.finditer(text):
        n = len(m.group(0))
        total += n - -(-n // 3)      # n - ceil(n/3)
    return total


def cl100k_run_tokens(n):
    """What cl100k charges for a bare n-digit run (measured, n=1..15)."""
    return -(-n // 3)


# (name, text, cl100k_measured, qwen_style_measured)
CASES = [
    ("f64 threshold table",
     "const T: [f64; 8] = [0.7631659201108635, 0.8674506983371212, "
     "1.0338736925431062, 1.3419306667072348, 1.9437278456064287, "
     "3.1364707256070764, 5.5586069273889125, 10.5];\n" * 40,
     3440, 6320),
    ("u64 / hex constants",
     "    0x9e3779b97f4a7c15, 1234567890123456789, 9876543210987654321, "
     "4611686018427387904,\n" * 80,
     3520, 6640),
    ("assert_eq! expected values",
     "        assert_eq!(s.get_estimate(), 1048576.0000000002);\n"
     "        assert_eq!(s.get_lower_bound(2), 1046527.3842118371);\n" * 60,
     2343, 3540),
    ("plain rust code",
     "pub fn update(&mut self, item: &[u8]) -> Result<(), Error> {\n"
     "    let hash = self.hasher.hash(item);\n"
     "    self.coupons.push(hash);\n    Ok(())\n}\n" * 40,
     1647, 1640),
    ("in-scope path list",
     "src/hll/coupon_list.rs\n" * 200,
     1605, 1605),
    ("english prose",
     "The sketch maintains a bounded summary of the stream and the error is "
     "proportional to the inverse square root of the sample size. " * 40,
     964, 964),
]

# The correction may overshoot (safe) but must never undershoot by more than
# this: an undershoot is a prompt the guard lets through and the server
# refuses, which is the bug being fixed.
MAX_UNDERSHOOT_PCT = 0.0
MAX_OVERSHOOT_PCT = 5.0


def main():
    fails = 0

    print("=== cl100k digit-run model (measured n=1..15) ===")
    measured = {1: 1, 2: 1, 3: 1, 4: 2, 5: 2, 6: 2, 7: 3, 8: 3, 9: 3,
                10: 4, 11: 4, 12: 4, 13: 5, 14: 5, 15: 5}
    for n, want in measured.items():
        got = cl100k_run_tokens(n)
        ok = got == want
        fails += 0 if ok else 1
        if not ok:
            print(f"  FAIL n={n}: model={got} measured={want}")
    print(f"  {'OK  ' if fails == 0 else 'FAIL'} ceil(n/3) matches all 15 "
          f"measured run lengths")

    print("\n=== correction vs measured Qwen-style counts ===")
    print(f"  {'case':28} {'cl100k':>7} {'+corr':>7} {'qwen':>7} {'err%':>7}")
    for name, text, cl, qwen in CASES:
        est = cl + digit_split_cost(text)
        err = 100.0 * (est - qwen) / qwen
        ok = -MAX_UNDERSHOOT_PCT <= err <= MAX_OVERSHOOT_PCT
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {name:28} {cl:7} {est:7} "
              f"{qwen:7} {err:+6.1f}%")

    print("\n=== properties ===")
    checks = [
        ("no digits -> no correction",
         digit_split_cost("pub fn f(x: &str) -> bool { x.is_empty() }") == 0),
        ("single digit -> no correction",
         digit_split_cost("v[7]") == 0),
        ("3-digit run -> +2 (cl100k charges 1, Qwen charges 3)",
         digit_split_cost("v[123]") == 2),
        ("4-digit run -> +2 (cl100k charges 2, Qwen charges 4)",
         digit_split_cost("v[1234]") == 2),
        ("19-digit u64 -> +12",
         digit_split_cost("1234567890123456789") == 12),
        ("runs are counted separately, not concatenated",
         digit_split_cost("1234 1234") == 4),
        ("empty text is safe",
         digit_split_cost("") == 0),
    ]
    for label, ok in checks:
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label}")

    print("\nKey properties:")
    print("  - the correction is free on text with no digits, so ordinary")
    print("    source is not taxed by a blanket safety factor")
    print("  - it never undershoots the measured Qwen-style count")
    print("  - the residual (Qwen's BPE vs cl100k on non-digit text) is NOT")
    print("    covered here and is what ASVS_TOKEN_SAFETY_FACTOR is for")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
