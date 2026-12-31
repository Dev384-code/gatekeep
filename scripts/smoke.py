"""Run the built gateway and lab fixture locally, check the foundation, clean up."""
import json
from pathlib import Path
import subprocess
import socket
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get(url, headers=None, method="GET", data=None):
    try:
        response = opener.open(urllib.request.Request(url, data=data, headers=headers or {}, method=method), timeout=2)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.headers, response.read()


def main():
    suffix = ".exe" if __import__("os").name == "nt" else ""
    binary = ROOT / "bin" / ("gatekeep" + suffix)
    issuer_binary = ROOT / "bin" / ("devissuer" + suffix)
    generated = subprocess.run([str(binary), "-generate-api-key"], capture_output=True, text=True, check=True, timeout=30).stdout
    api_key, key_hash = (line.rsplit(": ", 1)[1] for line in generated.splitlines())
    password = "smoke test password"
    password_hash = subprocess.run([str(binary), "-hash-password"], input=password, capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    processes = []
    def free_port():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    upstream_port, gateway_port, admin_port, issuer_port = (free_port() for _ in range(4))
    base = f"http://127.0.0.1:{gateway_port}"
    admin = f"http://127.0.0.1:{admin_port}"
    issuer = f"http://127.0.0.1:{issuer_port}"
    with open(ROOT / "bin" / "smoke.log", "w", encoding="utf-8") as log:
        config_path = ROOT / "bin" / "smoke.yaml"
        config_path.write_text(f"listen: '127.0.0.1:{gateway_port}'\nadmin_listen: '127.0.0.1:{admin_port}'\nroutes:\n  - name: lab\n    path_prefix: /api/\n    upstream: http://127.0.0.1:{upstream_port}\n"
                               f"  - name: private\n    path_prefix: /api/private/\n    upstream: http://127.0.0.1:{upstream_port}\n    auth: required\n    scopes: {{GET: [read]}}\n"
                               f"admin:\n  users: [{{name: smoke, role: admin, password_hash: '{password_hash}'}}]\n"
                               f"auth:\n  api_keys: [{{id: smoke, sha256: {key_hash}, scopes: [read]}}]\n  jwt: {{issuer: '{issuer}', audience: gatekeep-lab, jwks_url: '{issuer}/.well-known/jwks.json'}}\n", encoding="utf-8")
        try:
            processes.append(subprocess.Popen([__import__("sys").executable, "vulnshop/app.py", "--port", str(upstream_port)], cwd=ROOT, stdout=log, stderr=log))
            processes.append(subprocess.Popen([str(binary), "-config", str(config_path)], cwd=ROOT, stdout=log, stderr=log))
            processes.append(subprocess.Popen([str(issuer_binary), "-listen", f"127.0.0.1:{issuer_port}", "-issuer", issuer], cwd=ROOT, stdout=log, stderr=log))
            deadline = time.monotonic() + 30
            while True:
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError("A service exited; inspect bin/smoke.log")
                try:
                    if get(admin + "/readyz")[0] == 200 and get(issuer + "/.well-known/jwks.json")[0] == 200:
                        break
                except (OSError, urllib.error.URLError):
                    pass
                if time.monotonic() >= deadline:
                    raise RuntimeError("Services did not become ready")
                time.sleep(0.2)
            status, headers, body = get(base + "/api/products?search=hoodie")
            assert status == 200
            assert len(json.loads(body)["products"]) == 1
            assert len(headers["X-Request-ID"]) == 32
            assert headers["X-Content-Type-Options"] == "nosniff"
            assert get(base + "/no-route")[0] == 404
            assert get(admin + "/healthz")[0] == 200
            assert get(base + "/api/products?search=%27%20OR%201%3D1%20--")[0] == 403

            # The lab has no private resource, so its own 404 body proves the request got through.
            def private(headers=None, method="GET"):
                status, _, body = get(base + "/api/private/x", headers, method)
                return status, json.loads(body)["error"]

            def token(scope):
                return {"Authorization": "Bearer " + json.loads(get(f"{issuer}/token?sub=smoke&scope={scope}", method="POST")[2])["access_token"]}

            forwarded = (404, "not found")
            assert private()[0] == 401
            assert private({"X-API-Key": api_key + "x"})[0] == 401
            assert private({"X-API-Key": api_key}) == forwarded
            assert private({"X-API-Key": api_key}, "DELETE")[0] == 403
            assert private(token("read")) == forwarded
            assert private(token("other"))[0] == 403
            assert get(base + "/api/x/%2e%2e/private/x")[0] == 400

            def admin_post(path, value, headers=None):
                return get(admin + path, {"Content-Type": "application/json", "X-GateKeep-Local": "1", **(headers or {})}, "POST", json.dumps(value).encode())

            assert get(admin + "/api/v1/events")[0] == 401
            assert admin_post("/api/v1/login", {"username": "smoke", "password": "wrong"})[0] == 401
            status, headers, body = admin_post("/api/v1/login", {"username": "smoke", "password": password})
            assert status == 200
            session = {"Cookie": headers["Set-Cookie"].split(";")[0], "X-CSRF-Token": json.loads(body)["csrf"]}
            assert get(admin + "/api/v1/events", session)[0] == 200
            demo = json.loads(admin_post("/api/v1/demo", {"kind": "enumeration"}, session)[2])
            assert demo["statuses"][0] == 404 and demo["statuses"][-1] == 403  # banned part way through
            print("PASS: readiness, liveness, product proxy, request ID, security header, unknown route, SQLi block, API key, JWT, scopes, ambiguous path, admin login, automatic ban")
        finally:
            for process in reversed(processes):
                process.terminate()
            for process in processes:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    main()
