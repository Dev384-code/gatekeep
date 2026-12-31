"""Put the public website together in dist/site. The 3D fort, font and theme come from the dashboard."""
import pathlib
import shutil

root = pathlib.Path(__file__).resolve().parent.parent
out = root / "dist" / "site"
shutil.rmtree(out, ignore_errors=True)
shutil.copytree(root / "site", out)
for name in ("scene.js", "three.js", "theme.js", "archivo.woff2", "favicon.svg"):
    shutil.copy2(root / "internal" / "proxy" / "dashboard" / name, out / name)
print(f"Built {out}. Look at it with: python -m http.server 8000 --bind 127.0.0.1 --directory dist/site")
