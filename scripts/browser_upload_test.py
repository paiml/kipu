#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Drive a real headless Chromium through the browser uploader, end to end.

    scripts/browser_upload_test.py --endpoint http://127.0.0.1:8080 --handle ada --password '...'

It signs in, creates a model, drops files on the uploader (one of them over 32 MiB, so it is sent in
two parts), waits for hashing and upload, commits, and then checks that the model page lists the
files and that a download returns the same bytes. Chromium is started with --remote-debugging-port
and spoken to over the DevTools protocol with a tiny WebSocket client written here, so nothing needs
to be installed. Run it in a container or CI image: it starts a browser. Exits 1 on any failure.
"""
import urllib.parse
import argparse, base64, hashlib, json, os, random, shutil, socket, struct, subprocess, sys, tempfile, time, urllib.request


class Ws:
    """Just enough of RFC 6455 for the DevTools protocol: text frames, client-side masking."""

    def __init__(self, url):
        parsed = urllib.parse.urlparse(url)
        host, port, path = parsed.hostname, parsed.port, parsed.path
        self.sock = socket.create_connection((host, port))
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += self.sock.recv(1)
        assert b" 101 " in head.split(b"\r\n")[0], head

    def send(self, obj):
        data = json.dumps(obj).encode()
        mask = os.urandom(4)
        n = len(data)
        header = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.sock.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("browser closed the connection")
            buf += chunk
        return buf

    def recv(self):
        message = b""
        while True:
            b1, b2 = self._read(2)
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            message += self._read(n)
            if b1 & 0x80:
                return json.loads(message)


class Browser:
    def __init__(self, binary, port):
        self.profile = tempfile.mkdtemp(prefix="kipu-browser-")
        self.proc = subprocess.Popen([binary, "--headless=new", "--no-sandbox", "--disable-gpu", f"--remote-debugging-port={port}", f"--user-data-dir={self.profile}", "--window-size=1200,1000", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")
                self.ws = Ws(json.load(urllib.request.urlopen(req))["webSocketDebuggerUrl"])
                break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("could not reach the browser")
        self.next_id = 0
        self.console = []
        for method in ("Page.enable", "Runtime.enable", "DOM.enable", "Log.enable"):
            self.call(method)

    def call(self, method, **params):
        self.next_id += 1
        self.ws.send({"id": self.next_id, "method": method, "params": params})
        while True:
            msg = self.ws.recv()
            if msg.get("method") == "Runtime.exceptionThrown":
                self.console.append(msg["params"]["exceptionDetails"].get("text", "exception"))
            if msg.get("method") in ("Log.entryAdded",) and msg["params"]["entry"]["level"] == "error":
                self.console.append(msg["params"]["entry"]["text"])
            if msg.get("id") == self.next_id:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})

    def js(self, expression):
        result = self.call("Runtime.evaluate", expression=expression, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in result:
            raise RuntimeError(f"script failed: {result['exceptionDetails']}")
        return result["result"].get("value")

    def goto(self, url):
        self.call("Page.navigate", url=url)
        self.wait("document.readyState === 'complete'")

    def wait(self, condition, seconds=120, what=None):
        end = time.time() + seconds
        while time.time() < end:
            try:
                if self.js(condition):
                    return
            except RuntimeError:
                pass
            time.sleep(0.25)
        raise TimeoutError(what or condition)

    def screenshot(self, path):
        with open(path, "wb") as f:
            f.write(base64.b64decode(self.call("Page.captureScreenshot", format="png")["data"]))

    def close(self):
        self.proc.terminate()
        shutil.rmtree(self.profile, ignore_errors=True)


NODE_HASH = '''
const fs = require("fs");
(async () => {
  const wasm = await WebAssembly.instantiate(fs.readFileSync(process.argv[1]), {});
  const x = wasm.instance.exports;
  const SLICE = 1 << 20, input = x.kipu_alloc(SLICE), output = x.kipu_alloc(64);
  const fd = fs.openSync(process.argv[2], "r");
  const buf = Buffer.alloc(SLICE);
  x.kipu_hash_reset();
  for (;;) {
    const n = fs.readSync(fd, buf, 0, SLICE, null);
    if (n === 0) break;
    new Uint8Array(x.memory.buffer, input, n).set(buf.subarray(0, n));
    x.kipu_hash_update(input, n);
  }
  x.kipu_hash_finish(output);
  const o = Buffer.from(new Uint8Array(x.memory.buffer, output, 64));
  console.log(JSON.stringify({blake3: o.subarray(0, 32).toString("hex"), sha256: o.subarray(32).toString("hex")}));
})();
'''


def wasm_digests(path):
    wasm = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crates", "kipu-web", "assets", "uploader.wasm")
    return json.loads(subprocess.check_output(["node", "-e", NODE_HASH, wasm, path]))


def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        sys.exit(1)


def resume_scenario(browser, base, a, work, files):
    """Send part 1 of the big file by hand, as an interrupted upload would have, then let the
    uploader take the same file: it must send only the missing part."""
    name = f"resume-{int(time.time())}"
    # New bytes: the server keeps one copy of any blob, so the first scenario's file would be "present".
    data = random.Random(99).randbytes(a.big_mib * 1024 * 1024)
    big = os.path.join(work, "big.bin")
    with open(big, "wb") as f:
        f.write(data)
    files = {"big.bin": data}
    digests = wasm_digests(big)
    check(digests["sha256"] == hashlib.sha256(data).hexdigest(), "node and the wasm module agree with sha256sum")
    browser.goto(f"{base}/models/new")
    browser.js(f"document.querySelector('input[name=name]').value = {json.dumps(name)}; document.querySelector('form[action=\"/models/new\"]').submit();")
    browser.wait(f"location.pathname === '/models/{a.handle}/{name}'", 30, "resume model was not created")
    browser.goto(f"{base}/models/{a.handle}/{name}/upload")
    browser.wait("document.getElementById('uploader').dataset.ready === 'true'", 15, "uploader did not start")
    browser.js("var seed = document.createElement('input'); seed.type = 'file'; seed.id = 'seed'; document.body.appendChild(seed);")
    doc = browser.call("DOM.getDocument")["root"]["nodeId"]
    seed = browser.call("DOM.querySelector", nodeId=doc, selector="#seed")["nodeId"]
    browser.call("DOM.setFileInputFiles", nodeId=seed, files=[big])
    size = len(files["big.bin"])
    seeded = browser.js(f"""(async () => {{
        const root = document.getElementById('uploader'), file = document.getElementById('seed').files[0];
        const h = {{'X-CSRF-Token': root.dataset.csrf, 'Content-Type': 'application/json', 'Kipu-Protocol': '1'}};
        const plan = await (await fetch(root.dataset.api + '/preupload', {{method: 'POST', headers: h, body: JSON.stringify({{files: [{{path: 'big.bin', size: file.size, blake3: '{digests["blake3"]}', sha256: '{digests["sha256"]}'}}]}})}})).json();
        const m = plan.missing[0];
        const put = await fetch(m.part_url.replace('{{n}}', '1'), {{method: 'PUT', headers: {{'X-CSRF-Token': root.dataset.csrf}}, body: file.slice(0, m.part_size)}});
        const again = await (await fetch(root.dataset.api + '/preupload', {{method: 'POST', headers: h, body: JSON.stringify({{files: [{{path: 'big.bin', size: file.size, blake3: '{digests["blake3"]}', sha256: '{digests["sha256"]}'}}]}})}})).json();
        return JSON.stringify({{put: put.status, received: again.missing[0].received, parts: m.parts}});
    }})()""")
    check(json.loads(seeded) == {"put": 204, "received": [1], "parts": 2}, "part 1 of 2 was stored by hand, as an interrupted upload would leave it")
    browser.goto(f"{base}/models/{a.handle}/{name}/upload")
    browser.wait("document.getElementById('uploader').dataset.ready === 'true'", 15, "uploader did not restart")
    doc = browser.call("DOM.getDocument")["root"]["nodeId"]
    node = browser.call("DOM.querySelector", nodeId=doc, selector="#file-input")["nodeId"]
    browser.call("DOM.setFileInputFiles", nodeId=node, files=[big])
    browser.wait("!document.getElementById('commit-button').disabled", 300, "resumed upload did not finish")
    sent = browser.js("performance.getEntriesByType('resource').filter(e => e.initiatorType === 'xmlhttprequest' && e.name.includes('/parts/')).map(e => e.name.split('/').pop())")
    check(sent == ["2"], f"the uploader sent only the missing part (sent parts: {sent})")
    browser.js("document.getElementById('commit-button').click();")
    browser.wait(f"location.pathname === '/models/{a.handle}/{name}/files'", 30, "resume commit did not finish")
    got = browser.js(f"fetch('/models/{a.handle}/{name}/resolve/main/big.bin').then(r => r.arrayBuffer()).then(b => crypto.subtle.digest('SHA-256', b)).then(d => Array.from(new Uint8Array(d)).map(x => x.toString(16).padStart(2, '0')).join(''))")
    check(got == digests["sha256"], "the resumed file downloads with the right bytes")


FAKE_FOLDER_DROP = '''
(() => {
  const file = (path, text) => ({isFile: true, isDirectory: false, fullPath: path, file: cb => cb(new File([text], path.split('/').pop()))});
  const dir = (path, children) => ({isFile: false, isDirectory: true, fullPath: path, createReader() {
    let at = 0;
    return {readEntries(cb) { const batch = children.slice(at, at + 2); at += 2; cb(batch); }};
  }});
  const tree = dir('/pack', [file('/pack/a.txt', 'A'), file('/pack/b.txt', 'B'), dir('/pack/sub', [file('/pack/sub/c.txt', 'C')])]);
  const event = new Event('drop', {bubbles: true, cancelable: true});
  event.dataTransfer = {items: [{webkitGetAsEntry: () => tree}], files: []};
  document.getElementById('dropzone').dispatchEvent(event);
})();
'''


def folder_scenario(browser, base, a):
    """Drop a folder (entries are stand-ins that read in batches of two, as the real API does in
    batches) and check that every nested file arrives under its relative path."""
    name = f"folder-{int(time.time())}"
    browser.goto(f"{base}/models/new")
    browser.js(f"document.querySelector('input[name=name]').value = {json.dumps(name)}; document.querySelector('form[action=\"/models/new\"]').submit();")
    browser.wait(f"location.pathname === '/models/{a.handle}/{name}'", 30, "folder model was not created")
    browser.goto(f"{base}/models/{a.handle}/{name}/upload")
    browser.wait("document.getElementById('uploader').dataset.ready === 'true'", 15, "uploader did not start")
    browser.js(FAKE_FOLDER_DROP)
    browser.wait("document.querySelectorAll('.upload-row').length === 3", 10, "dropped folder rows did not appear")
    names = browser.js("Array.from(document.querySelectorAll('.upload-name')).map(e => e.textContent).sort()")
    check(names == ["pack/a.txt", "pack/b.txt", "pack/sub/c.txt"], f"a dropped folder keeps its relative paths ({names})")
    browser.wait("!document.getElementById('commit-button').disabled", 60, "folder upload did not finish")
    browser.js("document.getElementById('commit-button').click();")
    browser.wait(f"location.pathname === '/models/{a.handle}/{name}/files'", 30, "folder commit did not finish")
    check("pack/sub/c.txt" in browser.js("document.body.innerText"), "the nested file is in the repository")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--handle", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--browser", default=shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome") or "chromium")
    ap.add_argument("--port", type=int, default=9333)
    ap.add_argument("--shots", default=None, help="directory for screenshots")
    ap.add_argument("--big-mib", type=int, default=40)
    a = ap.parse_args()
    base = a.endpoint.rstrip("/")
    name = f"browser-{int(time.time())}"
    work = tempfile.mkdtemp(prefix="kipu-files-")
    rng = random.Random(7)
    files = {"small.txt": b"hello from the browser\n" * 40, "empty.bin": b"", "big.bin": rng.randbytes(a.big_mib * 1024 * 1024)}
    for fname, data in files.items():
        with open(os.path.join(work, fname), "wb") as f:
            f.write(data)
    browser = Browser(a.browser, a.port)
    try:
        browser.goto(f"{base}/login")
        browser.js(f"document.querySelector('input[name=handle]').value = {json.dumps(a.handle)}; document.querySelector('input[name=password]').value = {json.dumps(a.password)}; document.querySelector('form').submit();")
        browser.wait("location.pathname === '/models'", 30, "sign-in did not finish")
        check(True, "signed in")
        browser.goto(f"{base}/models/new")
        browser.js(f"document.querySelector('input[name=name]').value = {json.dumps(name)}; document.querySelector('form[action=\"/models/new\"]').submit();")
        browser.wait(f"location.pathname === '/models/{a.handle}/{name}'", 30, "model was not created")
        check(True, f"created {a.handle}/{name}")
        browser.goto(f"{base}/models/{a.handle}/{name}/upload")
        browser.wait("document.getElementById('uploader') && document.getElementById('uploader').dataset.ready === 'true'", 15, "uploader did not start")
        check(True, "uploader page loaded and wired")
        doc = browser.call("DOM.getDocument")["root"]["nodeId"]
        node = browser.call("DOM.querySelector", nodeId=doc, selector="#file-input")["nodeId"]
        browser.call("DOM.setFileInputFiles", nodeId=node, files=[os.path.join(work, f) for f in files])
        browser.wait("document.querySelectorAll('.upload-row').length === 3", 10, "rows did not appear")
        browser.wait("!document.getElementById('commit-button').disabled", 300, "uploads did not finish: " + str(browser.js("document.getElementById('upload-status').textContent + ' | ' + Array.from(document.querySelectorAll('.upload-state')).map(e => e.textContent).join(', ')")))
        check(True, "three files hashed and uploaded (one in two parts)")
        if a.shots:
            browser.screenshot(os.path.join(a.shots, "uploader-ready.png"))
        browser.js("document.getElementById('commit-message').value = 'Upload from the browser test'; document.getElementById('commit-button').click();")
        browser.wait(f"location.pathname === '/models/{a.handle}/{name}/files'", 30, "commit did not finish: " + str(browser.js("document.getElementById('upload-status').textContent")))
        text = browser.js("document.body.innerText")
        check(all(f in text for f in files), "the files page lists every uploaded file")
        check("Upload from the browser test" in text, "the commit message is shown")
        if a.shots:
            browser.screenshot(os.path.join(a.shots, "files-after-upload.png"))
        for fname, data in files.items():
            got = browser.js(f"fetch('/models/{a.handle}/{name}/resolve/main/{fname}').then(r => r.arrayBuffer()).then(b => crypto.subtle.digest('SHA-256', b)).then(d => Array.from(new Uint8Array(d)).map(x => x.toString(16).padStart(2, '0')).join(''))")
            check(got == hashlib.sha256(data).hexdigest(), f"download of {fname} matches the original")
        resume_scenario(browser, base, a, work, files)
        folder_scenario(browser, base, a)
        check(not browser.console, "no console errors" + (": " + "; ".join(browser.console) if browser.console else ""))
    finally:
        browser.close()
        shutil.rmtree(work, ignore_errors=True)
    print("browser upload test passed")


if __name__ == "__main__":
    main()
