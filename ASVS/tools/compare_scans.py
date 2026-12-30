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

"""Compare two ASVS scan reports of the same commit.

    python3 compare_scans.py BASELINE CANDIDATE [-o comparison.md]

BASELINE and CANDIDATE are report directories (the folder holding
consolidated.md, metadata.yml and _run_metrics.md) or .zip downloads of one.

It answers the questions a speed change has to answer before it is kept:

- How long did each step take, before and after?
- Which findings did both runs report, which did the baseline report that the
  candidate did not (possible lost recall), and which are new?
- Did severities or requirement verdicts move?

Findings are matched across the two runs by what they are about, not by
number (every run numbers from FINDING-001): shared files count most, then
CWE, ASVS sections and title words. A match is a judgment, so the
"baseline only" and "candidate only" lists are where to look by hand: a
baseline-only finding with a near-namesake among the candidate-only ones is
usually the same finding described differently.

No dependencies beyond the Python standard library.
"""

import argparse
import io
import os
import re
import sys
import zipfile

STOP = {"the", "and", "via", "with", "from", "into", "that", "this", "when", "where",
        "which", "could", "should", "using", "unsafe", "missing", "issue", "finding",
        "security", "vulnerability", "without", "allows", "does", "lack", "lacks", "user",
        "users", "data", "code", "file", "files", "application", "all", "are", "not",
        "for", "has", "can", "any", "may", "its", "their", "there", "only", "other"}
SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")


def load(path):
    """{file name: text} for the files of one report."""
    out = {}
    if os.path.isdir(path):
        for name in os.listdir(path):
            full = os.path.join(path, name)
            if os.path.isfile(full) and name.endswith((".md", ".yml", ".yaml")):
                with open(full, encoding="utf-8", errors="replace") as fh:
                    out[name] = fh.read()
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                name = info.filename.rsplit("/", 1)[-1]
                if name.endswith((".md", ".yml", ".yaml")) and not info.is_dir():
                    out[name] = io.TextIOWrapper(zf.open(info), encoding="utf-8",
                                                 errors="replace").read()
    else:
        sys.exit(f"{path}: not a directory or a zip file")
    if "consolidated.md" not in out:
        sys.exit(f"{path}: no consolidated.md")
    return out


def metadata(text):
    meta = {}
    for line in (text or "").splitlines():
        m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if m:
            meta[m.group(1)] = m.group(2).strip()
    return meta


def step_minutes(text):
    """{step: minutes} from _run_metrics.md (first row of each step)."""
    out = {}
    for line in (text or "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2 and re.match(r"^\d", cells[0]) and re.match(r"^\d+(\.\d+)?$", cells[1]):
            out.setdefault(cells[0], float(cells[1]))
    return out


def tier_tokens(text):
    """{(step, tier): (prompt tokens, generated tokens, cache %)}."""
    out = {}
    for line in (text or "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 7 and re.match(r"^\d", cells[0]) and cells[2] not in ("-", "tier"):
            def num(x):
                x = x.replace(",", "")
                return float(x) if re.match(r"^\d+(\.\d+)?$", x) else None
            out[(cells[0], cells[2])] = (num(cells[4]), num(cells[5]), cells[3])
    return out


def findings(text):
    """Parse the #### FINDING-NNN blocks of consolidated.md."""
    out = []
    parts = re.split(r"(?m)^####\s+(FINDING-\d+)\s*:\s*(.+?)\s*$", text)
    for i in range(1, len(parts) - 1, 3):
        fid, title, body = parts[i], parts[i + 1].strip(), parts[i + 2]
        # Stop at the next top-level section, so the last finding does not
        # swallow the rest of the report.
        body = re.split(r"(?m)^##\s", body)[0]
        f = {"id": fid, "title": title, "severity": "", "cwe": "", "sections": [], "files": []}
        rows = [l for l in body.splitlines() if l.strip().startswith("|")]
        if len(rows) >= 3:
            head = [c.strip().lower() for c in rows[0].strip().strip("|").split("|")]
            if head[:2] == ["attribute", "value"]:
                # The other layout: one attribute per row.
                row = {}
                for r in rows[2:]:
                    kv = [c.strip() for c in r.strip().strip("|").split("|")]
                    if len(kv) >= 2:
                        row[kv[0].strip("*").lower()] = kv[1]
            else:
                vals = [c.strip() for c in rows[2].strip().strip("|").split("|")]
                row = dict(zip(head, vals))
            sev = row.get("severity", "")
            f["severity"] = next((s for s in SEVERITIES if s.lower() in sev.lower()),
                                 "Informational" if "info" in sev.lower() else sev)
            m = re.search(r"CWE[-\s]?(\d+)", row.get("cwe", ""), re.I)
            f["cwe"] = f"CWE-{m.group(1)}" if m else ""
            f["sections"] = re.findall(r"\d+\.\d+\.\d+", row.get("asvs sections", ""))
            f["files"] = [re.sub(r"[:\s(].*$", "", x.strip().strip("`")) for x in
                          re.split(r"[,;<]|br>", row.get("files", "")) if x.strip()]
            f["files"] = [x for x in f["files"] if x and ("/" in x or "." in x)]
        out.append(f)
    return out


def statuses(text):
    out = {}
    m = re.search(r"\*\*Summary Statistics:\*\*([\s\S]*?)(?:\n---|\Z)", text)
    for line in (m.group(1) if m else "").splitlines():
        mm = re.match(r"^- \*\*(.+?)\*\*:\s*(\d+)", line.strip())
        if mm:
            out[mm.group(1)] = int(mm.group(2))
    return out


def tokens(title):
    return {t for t in re.findall(r"[a-z0-9]{4,}", title.lower())} - STOP


def score(a, b):
    s = 0.0
    fa, fb = {x.lower() for x in a["files"]}, {x.lower() for x in b["files"]}
    if fa & fb:
        s += 5
    elif {x.rsplit("/", 1)[-1] for x in fa} & {x.rsplit("/", 1)[-1] for x in fb}:
        s += 2
    if a["cwe"] and a["cwe"] == b["cwe"]:
        s += 2
    if set(a["sections"]) & set(b["sections"]):
        s += 2
    ta, tb = tokens(a["title"]), tokens(b["title"])
    if ta and tb:
        s += 6 * len(ta & tb) / len(ta | tb)
    return s


def match(base, cand, threshold):
    pairs = sorted(((score(a, b), i, j) for i, a in enumerate(base) for j, b in enumerate(cand)),
                   reverse=True)
    used_a, used_b, out = set(), set(), []
    for s, i, j in pairs:
        if s < threshold:
            break
        if i in used_a or j in used_b:
            continue
        used_a.add(i)
        used_b.add(j)
        out.append((base[i], cand[j], s))
    only_a = [f for i, f in enumerate(base) if i not in used_a]
    only_b = [f for j, f in enumerate(cand) if j not in used_b]
    return out, only_a, only_b


def sev_counts(fs):
    c = {s: 0 for s in SEVERITIES}
    for f in fs:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


def line(f):
    files = ", ".join(f["files"][:2]) + (" ..." if len(f["files"]) > 2 else "")
    return f"| {f['id']} | {f['severity']} | {f['title'].replace('|', '/')} | {files or '-'} |"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("baseline")
    ap.add_argument("candidate")
    ap.add_argument("-o", "--output", help="write the comparison here (default: stdout)")
    ap.add_argument("--threshold", type=float, default=6.0,
                    help="lowest match score counted as the same finding (default 6)")
    args = ap.parse_args()

    A, B = load(args.baseline), load(args.candidate)
    ma, mb = metadata(A.get("metadata.yml")), metadata(B.get("metadata.yml"))
    fa, fb = findings(A["consolidated.md"]), findings(B["consolidated.md"])
    pairs, only_a, only_b = match(fa, fb, args.threshold)

    out = ["# Scan comparison", "",
           f"- Baseline: `{args.baseline}` ({ma.get('repo', '?')} @ {ma.get('head_sha', '?')}, "
           f"{ma.get('scan_date', '?')})",
           f"- Candidate: `{args.candidate}` ({mb.get('repo', '?')} @ {mb.get('head_sha', '?')}, "
           f"{mb.get('scan_date', '?')})", ""]
    if ma.get("head_sha") and mb.get("head_sha") and ma["head_sha"] != mb["head_sha"]:
        out += [f"> **Different commits** ({ma['head_sha']} and {mb['head_sha']}): differences "
                f"below mix code changes with pipeline changes.", ""]
    if ma.get("asvs_level") != mb.get("asvs_level"):
        out += [f"> **Different ASVS levels** ({ma.get('asvs_level')} and {mb.get('asvs_level')}).", ""]

    sa, sb = step_minutes(A.get("_run_metrics.md")), step_minutes(B.get("_run_metrics.md"))
    if sa or sb:
        out += ["## Time", "", "| step | baseline min | candidate min | change |", "|---|---:|---:|---:|"]
        for step in sorted(set(sa) | set(sb), key=lambda k: [float(x) if x.replace('.', '', 1).isdigit()
                                                            else 0 for x in k.split()[:1]]):
            a, b = sa.get(step), sb.get(step)
            ch = f"{(b - a) / a * 100:+.0f}%" if a and b is not None else "-"
            out.append(f"| {step} | {a if a is not None else '-'} | {b if b is not None else '-'} | {ch} |")
        ta, tb = sum(sa.values()), sum(sb.values())
        out += [f"| **total** | **{ta:.1f}** | **{tb:.1f}** | "
                f"**{((tb - ta) / ta * 100):+.0f}%** |" if ta else "| total | - | - | - |", ""]
        xa, xb = tier_tokens(A.get("_run_metrics.md")), tier_tokens(B.get("_run_metrics.md"))
        if xa or xb:
            out += ["Model use by step and tier (prompt / generated tokens, prefix-cache hit rate):", "",
                    "| step | tier | baseline | candidate |", "|---|---|---|---|"]
            for key in sorted(set(xa) | set(xb)):
                def fmt(v):
                    if not v:
                        return "-"
                    p, g, c = v
                    return f"{p or 0:,.0f} / {g or 0:,.0f} / {c}"
                out.append(f"| {key[0]} | {key[1]} | {fmt(xa.get(key))} | {fmt(xb.get(key))} |")
            out.append("")

    ca, cb = sev_counts(fa), sev_counts(fb)
    out += ["## Findings", "", "| severity | baseline | candidate |", "|---|---:|---:|"]
    for s in SEVERITIES:
        if ca.get(s) or cb.get(s):
            out.append(f"| {s} | {ca.get(s, 0)} | {cb.get(s, 0)} |")
    out += [f"| **total** | **{len(fa)}** | **{len(fb)}** |", "",
            f"{len(pairs)} matched; {len(only_a)} only in the baseline; {len(only_b)} only in "
            f"the candidate. Recall of the baseline's findings: "
            f"{(len(pairs) / len(fa) * 100) if fa else 100:.0f}% overall"]
    hi_a = [f for f in fa if f["severity"] in ("Critical", "High")]
    hi_m = [p for p in pairs if p[0]["severity"] in ("Critical", "High")]
    if hi_a:
        out[-1] += f", {len(hi_m) / len(hi_a) * 100:.0f}% of Critical and High"
    out[-1] += "."
    out.append("")

    moved = [(a, b) for a, b, _ in pairs if a["severity"] != b["severity"]]
    if moved:
        out += ["### Severity changes among matched findings", "",
                "| baseline | candidate | title |", "|---|---|---|"]
        for a, b in moved:
            out.append(f"| {a['id']} {a['severity']} | {b['id']} {b['severity']} | {a['title']} |")
        out.append("")
    if only_a:
        out += ["### Only in the baseline (check these: possible lost recall)", "",
                "| id | severity | title | files |", "|---|---|---|---|"]
        out += [line(f) for f in sorted(only_a, key=lambda f: SEVERITIES.index(f["severity"])
                                        if f["severity"] in SEVERITIES else 9)]
        out.append("")
    if only_b:
        out += ["### Only in the candidate", "", "| id | severity | title | files |", "|---|---|---|---|"]
        out += [line(f) for f in sorted(only_b, key=lambda f: SEVERITIES.index(f["severity"])
                                        if f["severity"] in SEVERITIES else 9)]
        out.append("")
    if pairs:
        out += ["### Matched", "", "| baseline | candidate | score | title (baseline) |", "|---|---|---:|---|"]
        for a, b, s in sorted(pairs, key=lambda p: int(p[0]["id"].split("-")[1])):
            out.append(f"| {a['id']} | {b['id']} | {s:.1f} | {a['title']} |")
        out.append("")

    va, vb = statuses(A["consolidated.md"]), statuses(B["consolidated.md"])
    if va or vb:
        out += ["## Requirement verdicts", "", "| verdict | baseline | candidate |", "|---|---:|---:|"]
        for k in sorted(set(va) | set(vb)):
            out.append(f"| {k} | {va.get(k, 0)} | {vb.get(k, 0)} |")
        out.append("")
    for name in ("_filter_drop_log.md", "_review_queue.md"):
        ka = re.search(r"\*\*(?:Total dropped|Items needing review):\*\*\s*(\d+)", A.get(name, ""))
        kb = re.search(r"\*\*(?:Total dropped|Items needing review):\*\*\s*(\d+)", B.get(name, ""))
        if ka or kb:
            out.append(f"- {name}: {ka.group(1) if ka else '-'} -> {kb.group(1) if kb else '-'}")
    text = "\n".join(out).rstrip() + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
