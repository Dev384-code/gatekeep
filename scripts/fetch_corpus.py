"""Download labeled requests for cmd/evaluate into the ignored data directory.

Everything fetched is treated as text: it is parsed as JSON or lines and never
executed. Sources are pinned; see docs/EVALUATION.md for licenses.
"""
import collections
import concurrent.futures
import hashlib
import json
from pathlib import Path
import random
import re
import sys
import urllib.parse
import urllib.request
import zipfile

from remote_zip import open_remote

OUT = Path(__file__).resolve().parent.parent / "data" / "corpus"
BASE = "https://downloads.openappsec.io/waf-comparison-project/"
ETAGS = {"malicious": '"9fa7acec948a2b5c9f728d6fa06f8cad"', "legitimate": '"7f7b53e6e8d780e4d390c8070bffce88-71"'}
PATT = "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/312b98eca820b031c679500d85619321c10f7bf5/"
LISTS = {
    "sqli": ["SQL Injection/Intruder/" + n for n in ("Auth_Bypass", "Auth_Bypass2", "FUZZDB_MSSQL-WHERE_Time", "FUZZDB_MySQL-WHERE_Time", "FUZZDB_Postgres_Enumeration", "Generic_ErrorBased", "Generic_TimeBased", "Generic_UnionSelect", "SQLi_Polyglots")],
    "xss": ["XSS Injection/Intruders/" + n for n in ("BRUTELOGIC-XSS-STRINGS", "IntrudersXSS", "JHADDIX_XSS", "RSNAKE_XSS", "XSS_Polyglots", "xss_payloads_quick")],
    "traversal": ["Directory Traversal/Intruder/directory_traversal", "File Inclusion/Intruders/JHADDIX_LFI"],
    "cmdexe": ["Command Injection/Intruder/command-execution-unix", "Command Injection/Intruder/command_exec"],
}
SITES, PER_FILE, MAX_COMPRESSED, MAX_PLAIN = 100, 200, 800_000, 60_000_000


def half(key):
    """Assign a stable half, so a payload or website is never in both."""
    return "tune" if hashlib.sha256(key.encode()).digest()[0] < 128 else "holdout"


def member(z, info):
    if not info.filename.endswith(".json") or info.file_size > MAX_PLAIN:
        raise ValueError("unexpected member " + info.filename)
    return json.loads(z.read(info))


def record(group, attack, category, item):
    headers = {str(k): str(v) for k, v in (item.get("headers") or {}).items()}
    data = item.get("data") or ""
    return {"set": group, "attack": attack, "category": category, "method": item["method"], "url": item["url"], "headers": headers, "data": data if isinstance(data, str) else json.dumps(data)}


def attacks():
    _, f = open_remote(BASE + "malicious.zip", ETAGS["malicious"])
    with zipfile.ZipFile(f) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            category = Path(info.filename).stem
            for item in member(z, info):
                payload = item["data"] or urllib.parse.urlsplit(item["url"]).query or item["url"]
                # The GET and POST forms of one payload share a half.
                yield record(half(urllib.parse.unquote(payload.split("=", 1)[-1])), True, category, item)


def normal():
    url = BASE + "legitimate.zip"
    _, f = open_remote(url, ETAGS["legitimate"])
    with zipfile.ZipFile(f) as z:
        sites = collections.defaultdict(list)
        for info in z.infolist():
            if not info.is_dir() and info.compress_size <= MAX_COMPRESSED:
                name = re.sub(r"^browsing_(2024_)?", "", Path(info.filename).stem)
                sites[re.split(r"[_\-. ]", name)[0].lower()].append(info)
    rng = random.Random(20261230)
    chosen = [(s, rng.choice(sorted(sites[s], key=lambda i: i.filename))) for s in rng.sample(sorted(sites), min(SITES, len(sites)))]
    print(f"normal traffic: {len(chosen)} of {len(sites)} eligible sites, {sum(i.compress_size for _, i in chosen) / 1e6:.0f} MB")

    def fetch(pair):
        site, info = pair
        _, g = open_remote(url, ETAGS["legitimate"])
        with zipfile.ZipFile(g) as z:
            items = member(z, info)
        picked = random.Random(site).sample(items, min(PER_FILE, len(items)))
        return [record(half(site), False, site, i) for i in picked]

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for rows in pool.map(fetch, chosen):
            yield from rows


def independent():
    seen = set()
    for category, paths in LISTS.items():
        for path in paths:
            with urllib.request.urlopen(PATT + urllib.parse.quote(path + ".txt"), timeout=30) as r:
                text = r.read(1_000_000).decode("utf-8", "replace")
            for line in text.splitlines():
                if len(line.strip()) < 4 or line in seen:
                    continue
                seen.add(line)
                yield record("independent", True, category, {"method": "GET", "url": "/?p=" + urllib.parse.quote(line), "headers": {"User-Agent": "Mozilla/5.0"}})


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, rows in (("attacks", attacks), ("normal", normal), ("independent", independent)):
        counts = collections.Counter()
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8", newline="\n") as f:
            for row in rows():
                f.write(json.dumps(row) + "\n")
                counts[row["set"]] += 1
        digest = hashlib.sha256((OUT / f"{name}.jsonl").read_bytes()).hexdigest()
        print(name, dict(counts), "sha256", digest[:16])


if __name__ == "__main__":
    sys.exit(main())
