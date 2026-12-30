"""Turn cmd/evaluate results into the figures shown on the dashboard's Accuracy page.

Usage: python scripts/publish_accuracy.py BEFORE.json AFTER.json DATE
"""
import json
import pathlib
import sys

before, after = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:3])


def total(groups):
    return {k: sum(g[k] for g in groups.values()) for k in ("total", "refused")}


out = {"measured": sys.argv[3], "sets": {}}
for name in ("holdout", "independent"):
    new, old = after[name], before[name]
    entry = {"attacks": {c: {"total": r["total"], "refused": r["refused"], "before": old["attacks"][c]["refused"]} for c, r in sorted(new["attacks"].items())}}
    if new.get("normal"):
        entry["normal"] = {**total(new["normal"]), "before": total(old["normal"])["refused"], "sites": len(new["normal"])}
    out["sets"][name] = entry
target = pathlib.Path(__file__).parent.parent / "internal/proxy/accuracy.json"
target.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
print(json.dumps(out))
