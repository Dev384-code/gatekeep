import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from app import Handler, products


class ProductTests(unittest.TestCase):
    def test_benign_search(self):
        self.assertEqual(len(products("hoodie")), 1)

    def test_lab_injection_is_reproducible(self):
        self.assertEqual(len(products("' OR 1=1 --")), 3)


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, path, data=None):
        body = None if data is None else json.dumps(data).encode()
        try:
            response = urllib.request.urlopen(f"http://127.0.0.1:{self.server.server_port}{path}", body, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read())

    def test_endpoints(self):
        self.assertEqual(self.call("/api/login", {"username": "demo", "password": "demo"})[0], 200)
        self.assertEqual(self.call("/api/login", {"username": "demo", "password": "x"})[0], 401)
        self.assertEqual(self.call("/api/login", [])[0], 400)
        self.assertEqual(self.call("/api/reviews", {"review": "<b>x</b>"})[0], 201)
        self.assertIn("<b>x</b>", self.call("/api/reviews")[1]["reviews"])
        self.assertEqual(self.call("/api/orders")[0], 200)

    def test_files_are_simulated(self):
        self.assertIn("simulated", self.call("/api/files?name=../../etc/passwd")[1]["content"])
        self.assertEqual(self.call("/api/files?name=app.py")[0], 404)


if __name__ == "__main__":
    unittest.main()
