"""Meet developers where they work: pull requests, check runs, code scanning.

    python -m variantry.github sarif results/ingest.json --out variantry-triaged.sarif
        Triaged SARIF for GitHub code scanning (GHAS). Issues closed with evidence
        are kept but marked with a SARIF suppression whose justification is the
        evidence, so the alert list shows only what needs a person and every
        dismissal is explained.
    python -m variantry.github review results/ingest.json --changed catalog-api/app.py ... --out review.json
        A pull-request review: one comment per issue on a changed line, with the
        verdict, the evidence, the owner, and the fix-forward patch as a GitHub
        ```suggestion``` block when it's a one-hunk change.
    python -m variantry.github check results/ingest.json --out check.json
        A check run: conclusion (failure if anything exploitable), summary table, annotations.

With GITHUB_TOKEN, GITHUB_REPOSITORY and --pr / --sha, `review` and `check` also post.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

LEVEL = {"exploitable": "error", "needs_review": "warning", "not_exploitable": "note"}


def triaged_sarif(ingest: dict) -> dict:
    rules, results = {}, []
    for i in ingest["issues"]:
        rid = "variantry/" + ("dependency" if i["kind"] == "dep" else "-".join(f"cwe-{c}" for c in i["cwes"]) or "finding")
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": i["message"][:120] or rid},
                               "properties": {"tags": ["security"] + [f"external/cwe/cwe-{c}" for c in i["cwes"]],
                                              "security-severity": str(i["severity"] or 5.0)}})
        r = {"ruleId": rid, "level": LEVEL[i["verdict"]],
             "message": {"text": f"[{i['verdict']}] {i['why']} (reported by {', '.join(i['reported_by'])}; owner {' '.join(i['owners']) or 'none'})"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": i["file"]}, "region": {"startLine": max(1, i["line"])}}}],
             "partialFingerprints": {"variantryIssue/v1": i["key"]},
             "properties": {"variantry": {"verdict": i["verdict"], "evidence": i["evidence"], "tools": i["tools"]}}}
        if i["verdict"] == "not_exploitable":
            r["suppressions"] = [{"kind": "external", "status": "accepted", "justification": i["why"]}]
        results.append(r)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Variantry triage", "informationUri": "https://github.com/S18-01/variantry",
                                          "rules": list(rules.values())}}, "results": results}]}


def _suggestion(diff: str):
    """A single-hunk diff -> (replacement text, line to anchor on) for a GitHub suggestion block."""
    heads = list(re.finditer(r"^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@.*$", diff, flags=re.M))
    if len(heads) != 1:
        return None
    old = int(heads[0].group(1))
    body = [l for l in diff[heads[0].end():].split("\n") if l and l[0] in " -+"]
    minus, plus, anchor, prev_ctx = [], [], None, None
    for l in body:
        if l[0] == " ":
            if not plus:
                prev_ctx = (old, l[1:])
            old += 1
        elif l[0] == "-":
            minus.append(l[1:])
            anchor = anchor or old
            old += 1
        else:
            plus.append(l[1:])
    if len(minus) == 1:
        return "\n".join(plus), anchor
    if not minus and plus and prev_ctx:  # insertion: suggest on the line above, keeping it
        return "\n".join([prev_ctx[1]] + plus), prev_ctx[0]
    return None


def review(ingest: dict, changed: list[str]) -> dict:
    comments = []
    for i in ingest["issues"]:
        if i["kind"] != "code" or i["file"] not in changed or i["verdict"] == "not_exploitable":
            continue
        icon = {"exploitable": "🔴", "needs_review": "🟡"}[i["verdict"]]
        body = [f"{icon} **{i['verdict'].replace('_', ' ')}** · {', '.join('CWE-' + c for c in i['cwes'])} · "
                f"reported by {', '.join(i['tools'])}", "", i["why"]]
        p = i["evidence"].get("path")
        if p:
            body += ["", "Call path: `" + " → ".join(p) + "`"]
        if i["owners"]:
            body += ["", f"Owner: {' '.join(i['owners'])}"]
        line = i["line"]
        if i.get("fix"):
            sug = _suggestion(i["fix"]["diff"])
            if sug is not None:
                body += ["", f"Fix-forward ({i['fix']['label']}, verified by re-scan), replayed from the original fix:",
                         "```suggestion", sug[0], "```"]
                line = sug[1]
        comments.append({"path": i["file"], "line": line, "side": "RIGHT", "body": "\n".join(body)})
    ex = sum(1 for i in ingest["issues"] if i["verdict"] == "exploitable" and i["file"] in changed)
    return {"event": "REQUEST_CHANGES" if ex else "COMMENT",
            "body": f"Variantry triaged this change: {ex} exploitable, "
                    f"{sum(1 for i in ingest['issues'] if i['verdict'] == 'needs_review' and i['file'] in changed)} to review. "
                    f"Closed-with-evidence findings are not commented on; they're in the code-scanning view.",
            "comments": comments}


def check_run(ingest: dict, sha: str = "") -> dict:
    m = ingest["metrics"]
    rows = "\n".join(f"| {i['verdict']} | `{i['file']}:{i['line']}` | {', '.join('CWE-' + c for c in i['cwes']) or '-'} | "
                     f"{' '.join(i['owners'])} | {'✅' if i['fix'] else ''} |" for i in ingest["issues"] if i["verdict"] != "not_exploitable")
    ann = [{"path": i["file"], "start_line": max(1, i["line"]), "end_line": max(1, i["line"]),
            "annotation_level": {"exploitable": "failure", "needs_review": "warning"}[i["verdict"]],
            "title": f"{i['verdict']}: {', '.join('CWE-' + c for c in i['cwes'])}", "message": i["why"][:600]}
           for i in ingest["issues"] if i["verdict"] != "not_exploitable"][:50]
    return {"name": "Variantry assurance", "head_sha": sha, "status": "completed",
            "conclusion": "failure" if m["exploitable"] else ("neutral" if m["needs_review"] else "success"),
            "output": {"title": f"{m['exploitable']} exploitable · {m['needs_review']} to review · {m['closed_with_evidence']} closed with evidence",
                       "summary": f"{m['raw_findings']} findings from {', '.join(m['tools'])} → {m['unique_issues']} issues after dedupe. "
                                  f"{round(m['human_triage_reduction'] * 100)}% of findings need no human triage.",
                       "text": "| verdict | location | CWE | owner | verified fix |\n|---|---|---|---|---|\n" + rows,
                       "annotations": ann}}


def _post(path: str, payload: dict):
    tok, repo = os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY"]
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}{path}", data=json.dumps(payload).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def main(argv=None):
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("sarif"); s.add_argument("ingest"); s.add_argument("--out", required=True)
    r = sp.add_parser("review"); r.add_argument("ingest"); r.add_argument("--changed", nargs="*", default=None)
    r.add_argument("--pr", type=int); r.add_argument("--out")
    c = sp.add_parser("check"); c.add_argument("ingest"); c.add_argument("--sha", default=""); c.add_argument("--out")
    a = ap.parse_args(argv)
    ing = json.loads(Path(a.ingest).read_text())
    if a.cmd == "sarif":
        Path(a.out).write_text(json.dumps(triaged_sarif(ing), indent=1))
        sup = sum(1 for i in ing["issues"] if i["verdict"] == "not_exploitable")
        print(f"{len(ing['issues'])} results, {sup} suppressed with evidence -> {a.out}")
        return 0
    if a.cmd == "review":
        changed = a.changed if a.changed is not None else sorted({i["file"] for i in ing["issues"]})
        payload = review(ing, changed)
        if a.pr and os.environ.get("GITHUB_TOKEN"):
            _post(f"/pulls/{a.pr}/reviews", payload)
    else:
        payload = check_run(ing, a.sha)
        if a.sha and os.environ.get("GITHUB_TOKEN"):
            _post("/check-runs", payload)
    text = json.dumps(payload, indent=2)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text[:2500])
    return 0


if __name__ == "__main__":
    sys.exit(main())
