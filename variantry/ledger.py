"""Findings ledger: detection is half the job, remediation is the other half.

Each run of triage is folded into a ledger keyed by the issue's stable key:
  first_seen, last_seen, owner, verdict history, fixed_at (when it stops appearing),
  reopened (when a fixed issue comes back), and whether a verified fix-forward patch existed.

Metrics per run and per owner: open exploitable, fixed this run, time-to-fix
(median / p90), reopen rate, and how often a fix-forward patch was available
for what got fixed. These are the numbers that say whether security work is
actually landing, not only whether scanners fire.

    python -m variantry.ledger update results/ledger.json results/ingest.json [--now 2027-01-05T00:00:00Z]
    python -m variantry.ledger report results/ledger.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import statistics
import sys
from pathlib import Path


def _now(s=None):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else dt.datetime.now(dt.timezone.utc)


def update(ledger: dict, ingest: dict, now: dt.datetime) -> dict:
    entries = ledger.setdefault("entries", {})
    seen = set()
    ts = now.isoformat()
    for i in ingest["issues"]:
        k = i["key"]
        seen.add(k)
        e = entries.get(k)
        if e is None:
            e = entries[k] = {"key": k, "file": i["file"], "line": i["line"], "cwes": i["cwes"], "owners": i["owners"],
                              "first_seen": ts, "history": [], "fixed_at": None, "reopened": 0,
                              "fix_available": bool(i.get("fix"))}
        elif e["fixed_at"]:
            e["reopened"] += 1
            e["fixed_at"] = None
        e["last_seen"] = ts
        e["verdict"] = i["verdict"]
        e["fix_available"] = e["fix_available"] or bool(i.get("fix"))
        if not e["history"] or e["history"][-1]["verdict"] != i["verdict"]:
            e["history"].append({"at": ts, "verdict": i["verdict"]})
    for k, e in entries.items():
        if k not in seen and not e["fixed_at"]:
            e["fixed_at"] = ts
    ledger.setdefault("runs", []).append({"at": ts, "issues": len(ingest["issues"])})
    return ledger


def report(ledger: dict) -> dict:
    E = list(ledger.get("entries", {}).values())
    open_ = [e for e in E if not e["fixed_at"]]
    fixed = [e for e in E if e["fixed_at"] and e.get("verdict") != "not_exploitable"]
    ttf = sorted((_now(e["fixed_at"]) - _now(e["first_seen"])).total_seconds() / 86400 for e in fixed)
    last = ledger["runs"][-1]["at"] if ledger.get("runs") else None
    by_owner = {}
    for e in open_:
        if e["verdict"] == "exploitable":
            for o in e["owners"] or ["(unowned)"]:
                by_owner[o] = by_owner.get(o, 0) + 1
    return {"runs": len(ledger.get("runs", [])), "open_exploitable": sum(e["verdict"] == "exploitable" for e in open_),
            "open_needs_review": sum(e["verdict"] == "needs_review" for e in open_),
            "closed_with_evidence": sum(e["verdict"] == "not_exploitable" for e in open_),
            "fixed_total": len(fixed), "fixed_this_run": sum(1 for e in fixed if e["fixed_at"] == last),
            "time_to_fix_days_median": round(statistics.median(ttf), 2) if ttf else None,
            "time_to_fix_days_p90": round(ttf[int(0.9 * (len(ttf) - 1))], 2) if ttf else None,
            "fixed_with_fix_forward": sum(1 for e in fixed if e["fix_available"]),
            "reopened": sum(e["reopened"] for e in E), "open_exploitable_by_owner": by_owner}


def main(argv=None):
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    u = sp.add_parser("update"); u.add_argument("ledger"); u.add_argument("ingest"); u.add_argument("--now")
    r = sp.add_parser("report"); r.add_argument("ledger")
    a = ap.parse_args(argv)
    p = Path(a.ledger)
    led = json.loads(p.read_text()) if p.exists() else {}
    if a.cmd == "update":
        led = update(led, json.loads(Path(a.ingest).read_text()), _now(a.now))
        p.write_text(json.dumps(led, indent=2) + "\n")
    print(json.dumps(report(led), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
