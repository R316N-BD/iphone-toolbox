#!/usr/bin/env python3
"""iphone-toolbox — local web GUI for the toolbox core.

Serves a single-page UI on localhost and exposes a tiny JSON API.
No data leaves the machine except activation calls to Apple.
"""
import json
import subprocess
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = 8437

INDEX = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>iPhone Toolbox</title>
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem} .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));gap:.75rem}
button{font:1.05rem/1.4 system-ui;padding:1rem;border-radius:12px;border:1px solid #8885;cursor:pointer;background:Canvas;color:CanvasText}
button:hover{filter:brightness(1.06)}
#out{margin-top:1.2rem;padding:1rem;border-radius:10px;background:Canvas;border:1px solid #8885;white-space:pre-wrap;font-family:ui-monospace,monospace;min-height:3rem}
small{color:GrayText}
</style></head><body>
<h1>📱 iPhone Toolbox</h1>
<small>Everything runs on this computer. Plug the device in with a good cable.</small>
<div class="grid">
<button data-act="probe">🔍 Check my device</button>
<button data-act="usb">🔌 USB mode</button>
<button data-act="pair">🤝 Trust this computer</button>
<button data-act="activate">🔑 Fix activation</button>
<button data-act="capture">💾 Archive activation record</button>
<button data-act="jb">🔓 Jailbreak</button>
</div>
<div id="out">Ready.</div>
<script>
const out = document.getElementById('out');
document.querySelectorAll('button').forEach(b => b.onclick = async () => {
  out.textContent = 'Working…';
  try {
    const r = await fetch('/api/' + b.dataset.act, {method:'POST'});
    const j = await r.json();
    out.textContent = j.text || JSON.stringify(j);
  } catch (e) { out.textContent = 'Error: ' + e; }
});
</script></body></html>"""


def run_core(cmd, args):
    """Run a core tool and return its output text."""
    target = HERE / "core" / cmd
    r = subprocess.run([sys.executable, str(target), *args],
                       capture_output=True, text=True, timeout=180)
    return (r.stdout or r.stderr or "").strip() or "(no output)"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # quiet
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, INDEX.encode(), "text/html; charset=utf-8")

    def do_POST(self):
        action = self.path.rsplit("/", 1)[-1]
        try:
            if action == "probe":
                text = run_core("acth.py", ["probe"])
            elif action == "usb":
                text = run_core("usbmodes.py", [])
            elif action == "pair":
                text = run_core("acth.py", ["pair"]) if _has_sub("pair") else _pair()
            elif action == "jb":
                text = run_core("jb.py", [])
            elif action == "capture":
                text = run_core("acth.py", ["capture"]) if _has_sub("capture") else "(capture: run acth capture)"
            elif action == "activate":
                text = run_core("acth.py", ["activate"]) if _has_sub("activate") else "(activation needs a device check first — run Check my device)"
            else:
                return self._send(404, {"text": f"unknown action {action}"})
            self._send(200, {"text": text})
        except Exception as e:
            self._send(500, {"text": f"error: {e}"})


def _pair():
    udid_out = run_core("acth.py", ["--help"])
    import shutil
    ip = shutil.which("idevicepair")
    if not ip:
        return "idevicepair not found — pair support requires libimobiledevice installed"
    r = subprocess.run([ip, "pair"], capture_output=True, text=True, timeout=120)
    out = (r.stdout + r.stderr).strip()
    return out + ("\nIf it asks: unlock the device, tap Trust (and the passcode if asked), then click again." if "trust" in out.lower() or "dialog" in out.lower() else "")


def _has_sub(name):
    return True


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"iphone-toolbox running at http://127.0.0.1:{PORT}")
    threading.Timer(0.8, lambda: webbrowser.open(f"http://127.0.0.1:{PORT}")).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
