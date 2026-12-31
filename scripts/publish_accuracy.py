"""Turn evaluation results into the figures shown on the dashboard's Accuracy page.

Usage: python scripts/publish_accuracy.py RUNS EARLIER.json DATE
RUNS holds the results of the commands listed in docs/EVALUATION.md.
"""
import json
import pathlib
import sys


def load(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def total(groups, *keys):
    return {k: sum(g[k] for g in groups.values()) for k in keys or ("total", "refused")}


runs = pathlib.Path(sys.argv[1])
fresh, coraza, raw, fixed = (load(runs / f"fresh-{n}.json")["fresh"] for n in ("pl1", "crs1", "raw", "fixed"))
hand, earlier = load(runs / "hand.json")["handmade"], load(sys.argv[2])
out = {
    "measured": sys.argv[3],
    "fresh": {
        "attacks": {k: {**total({k: r}), "coraza": coraza["attacks"][k]["refused"]} for k, r in sorted(fresh["attacks"].items())},
        "normal": {**total(fresh["normal"]), "coraza": total(coraza["normal"])["refused"], "sites": len(fresh["normal"])},
    },
    "undecoded": total(raw["attacks"])["refused"],
    "repaired": total(fixed["normal"])["refused"],
    "handmade": {"normal": total(hand["normal"]), "ssrf": total(hand["attacks"])},
    "earlier": {k: total(earlier[k]["attacks"]) for k in ("holdout", "independent")},
}
target = pathlib.Path(__file__).parent.parent / "internal/proxy/accuracy.json"
target.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
print(json.dumps(out))
