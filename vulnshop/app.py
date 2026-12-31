"""Local lab fixture. Intentionally SQL-injectable; never publish its port."""
import argparse
import json
import sqlite3
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def products(search):
    with sqlite3.connect(":memory:") as db:
        db.executescript("CREATE TABLE products(id INTEGER, name TEXT, price REAL);"
                         "INSERT INTO products VALUES(1,'GateKeep hoodie',49),(2,'Security notebook',12),(3,'Lab sticker',3);")
        # Intentional lab vulnerability, used to demonstrate gateway protection.
        return db.execute("SELECT id,name,price FROM products WHERE name LIKE '%" + search + "%'").fetchall()


# Only these strings can be "read": the lab demonstrates traversal without
# exposing the real disk. Commands and fetches below are simulated likewise.
FILES = {"public/readme.txt": "Welcome to VulnShop", "secret/flag.txt": "FLAG{traversal}", "../../etc/passwd": "root:x:0:0:simulated"}
REVIEWS = deque(["Great hoodie!"], maxlen=100)
USERS = {"demo": "demo", "alice": "sunshine"}  # Intentionally weak; fictional people.
ORDERS = {1: {"id": 1, "owner": "demo", "item": "GateKeep hoodie"}, 2: {"id": 2, "owner": "alice", "item": "Security notebook"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length)) if 0 <= length <= 65536 else None
        except ValueError:
            data = None
        path = urlsplit(self.path).path
        if not isinstance(data, dict):
            self.reply(400, {"error": "JSON object required"})
        elif path == "/api/login":
            known = USERS.get(str(data.get("username")))
            if known is None:
                self.reply(401, {"ok": False, "error": "no such user"})  # Intentionally reveals which names exist.
            elif known != data.get("password"):
                self.reply(401, {"ok": False, "error": "wrong password"})
            else:
                self.reply(200, {"ok": True})
        elif path == "/api/reviews":
            REVIEWS.append(str(data.get("review", "")))  # Intentionally stored without sanitizing.
            self.reply(201, {"ok": True})
        else:
            self.reply(404, {"error": "not found"})

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        status = 200
        if parsed.path == "/healthz":
            result = {"status": "ok"}
        elif parsed.path == "/api/products":
            try:
                result = {"products": products(query.get("search", [""])[0])}
            except sqlite3.Error:
                status, result = 400, {"error": "invalid search"}
        elif parsed.path == "/api/orders":
            result = {"orders": [{"id": 1, "item": "GateKeep hoodie"}], "caller": self.headers.get("X-Auth-Principal")}
        elif parsed.path.startswith("/api/orders/"):
            # Intentionally shows any order to anyone (broken object-level authorization).
            order = ORDERS.get(int(parsed.path[12:])) if parsed.path[12:].isdecimal() else None
            status, result = (200, order) if order else (404, {"error": "no such order"})
        elif parsed.path == "/api/admin/users":
            result = {"users": sorted(USERS)}  # Intentionally has no role check.
        elif parsed.path == "/api/reviews/page":
            # Intentionally unescaped: stored cross-site scripting.
            self.reply(200, "<!doctype html><title>Reviews</title><ul>" + "".join(f"<li>{r}</li>" for r in REVIEWS) + "</ul>")
            return
        elif parsed.path == "/api/reviews":
            result = {"reviews": list(REVIEWS)}
        elif parsed.path == "/api/files":
            name = query.get("name", ["public/readme.txt"])[0]
            status, result = (200, {"content": FILES[name]}) if name in FILES else (404, {"error": "no such file"})
        elif parsed.path == "/api/ping":
            result = {"simulated_command": "ping -c 1 " + query.get("host", ["localhost"])[0]}
        elif parsed.path == "/api/fetch":
            result = {"simulated_fetch": query.get("url", [""])[0]}
        else:
            status, result = 404, {"error": "not found"}
        self.reply(status, result)

    def reply(self, status, result):
        page = isinstance(result, str)
        body = (result if page else json.dumps(result)).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if page else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=18080, type=int)
    args = parser.parse_args()
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
