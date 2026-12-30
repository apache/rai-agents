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

"""Check the HEAVY content budget and the in-scope path-list cap.

Two claims are made in the patch and both are testable without the pipeline:

  1. The new budget is ALGEBRAICALLY IDENTICAL to the old one everywhere the
     old one was safe -- inventory within its cap, or the excess within the
     window's slack -- and only differs where the old one handed out file
     content against a budget the prefix had already spent.

  2. The path list, capped, always leaves at least _min_code_tokens for code,
     and the paths it drops are reported by count instead of vanishing.

Numbers below are the production shape: HEAVY_CONTEXT 97,000 (the llmao
config's INPUT budget for qwen3.8-27b, already net of the 32,768 max_tokens
ceiling), ASVS_HEAVY_INPUT_FRACTION 0.40, max_tokens 32,000.
"""

HEAVY_CONTEXT = 97_000
INPUT_FRACTION = 0.40
HEAVY_OUT = 32_000

SAFE_OPUS_LIMIT = int(HEAVY_CONTEXT * INPUT_FRACTION)          # 38,800
BASE_INV_CAP = int(SAFE_OPUS_LIMIT * 0.15)                     # 5,820
SLACK = HEAVY_CONTEXT - SAFE_OPUS_LIMIT - HEAVY_OUT - 2048     # 24,152
PROMPT_CEILING = int(HEAVY_CONTEXT * 0.80)                     # 77,600
MIN_CODE = max(4096, int(SAFE_OPUS_LIMIT * 0.25))              # 9,700


def old_budget(system, inventory, template):
    return SAFE_OPUS_LIMIT - system - min(inventory, BASE_INV_CAP) - template


def new_budget(system, inventory, template):
    slack_used = max(0, min(SLACK, inventory - BASE_INV_CAP))
    b = SAFE_OPUS_LIMIT + slack_used - system - inventory - template
    return max(b, MIN_CODE)


def scope_cap(system, inventory, template):
    return max(0, PROMPT_CEILING - template - MIN_CODE - system - inventory)


def main():
    fails = 0
    SYS, TMPL = 3_500, 40

    print(f"SAFE_OPUS_LIMIT {SAFE_OPUS_LIMIT:,}  _base_inv_cap {BASE_INV_CAP:,}"
          f"  _slack {SLACK:,}  ceiling {PROMPT_CEILING:,}  min code {MIN_CODE:,}\n")

    print("=== budget: identical where the old one was safe ===")
    print(f"  {'inventory':>10} {'old':>8} {'new':>8} {'prefix+code':>12}")
    rows = [
        ("within cap", 2_000, True),
        ("at cap", BASE_INV_CAP, True),
        ("over cap, within slack", BASE_INV_CAP + 10_000, True),
        ("at cap+slack", BASE_INV_CAP + SLACK, True),
        ("over cap+slack", BASE_INV_CAP + SLACK + 15_000, False),
        ("absurd (uncapped path list)", 70_000, False),
    ]
    for label, inv, want_same in rows:
        o, n = old_budget(SYS, inv, TMPL), new_budget(SYS, inv, TMPL)
        same = o == n
        ok = same == want_same
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} {label:30} {inv:8,} {o:8,} {n:8,}"
              f"   {'same' if same else 'tighter'}")

    print("\n=== the old budget overflowed; the new one does not (or says so) ===")
    for label, inv, _ in rows:
        o, n = old_budget(SYS, inv, TMPL), new_budget(SYS, inv, TMPL)
        old_prompt = SYS + inv + TMPL + max(0, o)
        new_prompt = SYS + inv + TMPL + max(0, n)
        old_ok = old_prompt <= PROMPT_CEILING
        new_ok = new_prompt <= PROMPT_CEILING
        # Where the new budget is floored at MIN_CODE the prompt can still
        # exceed the ceiling -- by design: the per-batch fit logic then drops
        # the inventory. What must never happen is the NEW one being worse.
        ok = new_prompt <= old_prompt
        if not ok:
            fails += 1
        print(f"  {'OK  ' if ok else 'FAIL'} inv {inv:7,}: old prompt "
              f"{old_prompt:7,} {'fits' if old_ok else 'OVER'}   new "
              f"{new_prompt:7,} {'fits' if new_ok else 'floored'}")

    print("\n=== path-list cap always leaves room for code ===")
    for inv in (2_000, 14_550, 40_000, 70_000, 120_000):
        cap = scope_cap(SYS, inv, TMPL)
        prefix = SYS + inv + cap + TMPL
        ok = cap == 0 or prefix + MIN_CODE <= PROMPT_CEILING
        if not ok:
            fails += 1
        note = ("list suppressed entirely" if cap == 0
                else f"prefix {prefix:,} + {MIN_CODE:,} code fits {PROMPT_CEILING:,}")
        print(f"  {'OK  ' if ok else 'FAIL'} inventory {inv:7,} -> path list may "
              f"use {cap:7,}; {note}")

    print("\n=== an uncapped list is what the cap prevents ===")
    # ~9,700 files, ~7 tokens a path: the shape of a repo audited whole.
    uncapped = 9_700 * 7
    inv = 14_550                      # the inventory, already at its own cap
    cap = scope_cap(SYS, inv, TMPL)
    # Uncapped, system + inventory + list leaves less than MIN_CODE for code.
    ok = (SYS + inv + uncapped + TMPL + MIN_CODE > PROMPT_CEILING
          and cap < uncapped)
    if not ok:
        fails += 1
    print(f"  {'OK  ' if ok else 'FAIL'} 9,700 paths at ~7 tokens = {uncapped:,} "
          f"tokens; uncapped prefix would be "
          f"{SYS + inv + uncapped + TMPL:,} of a {PROMPT_CEILING:,} ceiling, "
          f"leaving {PROMPT_CEILING - (SYS + inv + uncapped + TMPL):,} for code")
    print(f"       -> the cap allows {cap:,} of it and names the rest by count")

    print("\nKey properties:")
    print("  - the new budget never exceeds the old one, so no batch grows")
    print("  - it is exactly the old one while the inventory fits its slack")
    print("  - the path list can never crowd code below _min_code_tokens")
    print("  - when the prefix still will not fit, the budget is floored and")
    print("    logged, and the per-batch fit logic drops the inventory")
    print("\n" + ("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)"))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
