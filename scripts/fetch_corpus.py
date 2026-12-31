"""Download labeled requests for cmd/evaluate into the ignored data directory.

Everything fetched is treated as text: it is parsed as JSON or lines and never
executed. Sources are pinned; run it plain, then with the argument fresh. See docs/EVALUATION.md for licenses.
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
# The second round, collected after the rules had been changed again. No earlier
# payload or website is repeated.
SECLISTS = "https://raw.githubusercontent.com/danielmiessler/SecLists/e867fc0b911d71645f081e66070e0bae35ba6a94/Fuzzing/"
RISKS = "Databases/SQLi/sqlmap-risk-classified/"
FRESH = {
    "sqli": ["Databases/SQLi/" + n for n in ("Generic-SQLi", "Generic-BlindSQLi.fuzzdb", "MSSQL.fuzzdb", "MySQL.fuzzdb", "MySQL-SQLi-Login-Bypass.fuzzdb", "Oracle.fuzzdb", "quick-SQLi", "sqli.auth.bypass")]
    + [RISKS + "High-Risk-Payloads/" + n for n in ("boolean_blind", "error_based", "time_blind")]
    + [RISKS + "Medium-Risk-Payloads/" + n for n in ("stacked_queries", "time_blind")]
    + [RISKS + "Low-Risk-Payloads/" + n for n in ("boolean_blind", "error_based", "inline_query", "stacked_queries", "time_blind")],
    "xss": ["XSS/robot-friendly/XSS-" + n for n in ("Cheat-Sheet-PortSwigger", "payloadbox", "Vectors-Mario", "Somdev", "BruteLogic")],
    "traversal": ["LFI/LFI-LFISuite-pathtotest", "LFI/LFI-linux-and-windows_by-1N3@CrowdShield", "LFI/Linux/LFI-gracefulsecurity-linux", "LFI/Windows/Windows-LFI-Payloads_by-adeadfed"],
    "cmdexe": ["command-injection-commix"],
    "xxe": ["XXE-Fuzzing"],
}
FRESH_SITES, FRESH_MOST = 60, 3000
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


def normal(group=None):
    url = BASE + "legitimate.zip"
    _, f = open_remote(url, ETAGS["legitimate"])
    with zipfile.ZipFile(f) as z:
        sites = collections.defaultdict(list)
        for info in z.infolist():
            if not info.is_dir() and info.compress_size <= MAX_COMPRESSED:
                name = re.sub(r"^browsing_(2024_)?", "", Path(info.filename).stem)
                sites[re.split(r"[_\-. ]", name)[0].lower()].append(info)
    rng = random.Random(20261230)
    names = rng.sample(sorted(sites), min(SITES, len(sites)))
    if group:
        rng = random.Random(20261231)
        names = rng.sample(sorted(set(sites) - set(names)), FRESH_SITES)
    chosen = [(s, rng.choice(sorted(sites[s], key=lambda i: i.filename))) for s in names]
    print(f"normal traffic: {len(chosen)} of {len(sites)} eligible sites, {sum(i.compress_size for _, i in chosen) / 1e6:.0f} MB")

    def fetch(pair):
        site, info = pair
        _, g = open_remote(url, ETAGS["legitimate"])
        with zipfile.ZipFile(g) as z:
            items = member(z, info)
        picked = random.Random(site).sample(items, min(PER_FILE, len(items)))
        return [record(group or half(site), False, site, i) for i in picked]

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for rows in pool.map(fetch, chosen):
            yield from rows


def lines(base, lists, seen):
    for category, paths in lists.items():
        found = []
        for path in paths:
            with urllib.request.urlopen(base + urllib.parse.quote(path + ".txt"), timeout=30) as r:
                text = r.read(1_000_000).decode("utf-8", "replace")
            for line in text.splitlines():
                if len(line.strip()) >= 4 and line not in seen:
                    seen.add(line)
                    found.append(line)
        yield category, found


def request(group, category, line):
    return record(group, True, category, {"method": "GET", "url": "/?p=" + urllib.parse.quote(line), "headers": {"User-Agent": "Mozilla/5.0"}})


def independent():
    for category, found in lines(PATT, LISTS, set()):
        yield from (request("independent", category, x) for x in found)


def fresh():
    seen = set()
    for name in ("attacks", "independent"):
        with open(OUT / f"{name}.jsonl", encoding="utf-8") as f:
            for row in map(json.loads, f):
                payload = row["data"] or urllib.parse.urlsplit(row["url"]).query or row["url"]
                seen.add(urllib.parse.unquote(payload.split("=", 1)[-1]))
    for category, found in lines(SECLISTS, FRESH, seen):
        if len(found) > FRESH_MOST:
            found = random.Random(category).sample(found, FRESH_MOST)
        yield from (request("fresh", category, x) for x in found)
    yield from normal("fresh")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rounds = {"first": (("attacks", attacks), ("normal", normal), ("independent", independent)), "fresh": (("fresh", fresh),)}
    for name, rows in rounds[sys.argv[1] if len(sys.argv) > 1 else "first"]:
        counts = collections.Counter()
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8", newline="\n") as f:
            for row in rows():
                f.write(json.dumps(row) + "\n")
                counts[row["set"]] += 1
        digest = hashlib.sha256((OUT / f"{name}.jsonl").read_bytes()).hexdigest()
        print(name, dict(counts), "sha256", digest[:16])


if __name__ == "__main__":
    sys.exit(main())
