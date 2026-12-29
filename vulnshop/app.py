"""Local lab fixture. Intentionally SQL-injectable; never publish its port."""
import argparse
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def products(search):
    with sqlite3.connect(":memory:") as db:
        db.executescript("CREATE TABLE products(id INTEGER, name TEXT, price REAL);"
                         "INSERT INTO products VALUES(1,'Bulwark hoodie',49),(2,'Security notebook',12),(3,'Lab sticker',3);")
        # Intentional lab vulnerability, used to demonstrate gateway protection.
        return db.execute("SELECT id,name,price FROM products WHERE name LIKE '%" + search + "%'").fetchall()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        status = 200
        if parsed.path == "/healthz":
            result = {"status": "ok"}
        elif parsed.path == "/api/products":
            try:
                result = {"products": products(parse_qs(parsed.query).get("search", [""])[0])}
            except sqlite3.Error:
                status, result = 400, {"error": "invalid search"}
        else:
            status, result = 404, {"error": "not found"}
        body = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=18080, type=int)
    args = parser.parse_args()
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
