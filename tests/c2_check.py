"""Ende-zu-Ende-Check gegen einen laufenden C2 (Kontrollkanal, TLS).

Prueft Verb, Upload/Download (bytegenau), SOCKS, Forward und Scan gegen den
ersten verbundenen Agenten.

  python3 tests/c2_check.py --token <token> [--port 8788] [--host 127.0.0.1]
                            [--ca data/control.pem] [--insecure]
"""
import argparse
import asyncio
import base64
import hashlib
import json
import os
import ssl
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads.c2 import proto as P          # noqa: E402


class Conn:
    def __init__(self, r, w):
        self.r, self.w = r, w
        self.events = []
        self.buf = b""
        self.xfer = None
        self.xfer_done = asyncio.Event()

    async def send(self, line):
        self.w.write((line + "\n").encode())
        await self.w.drain()

    async def pump(self, seconds):
        end = asyncio.get_event_loop().time() + seconds
        while asyncio.get_event_loop().time() < end:
            try:
                line = await asyncio.wait_for(self.r.readline(), 1)
            except asyncio.TimeoutError:
                continue
            if not line:
                raise ConnectionError("Verbindung zu")
            text = line.decode(errors="replace").rstrip("\n")
            if text.startswith("evt "):
                self.events.append(json.loads(text[4:]))
            elif text.startswith("xfer-part "):
                if self.xfer is not None:
                    self.xfer.extend(base64.b64decode(text[10:]))
            elif text.startswith("xfer-end"):
                if self.xfer is not None:
                    self.xfer_done.set()

    async def wait(self, prefix, timeout=25):
        """Auf eine Antwortzeile mit Prefix warten, Events sammeln."""
        end = asyncio.get_event_loop().time() + timeout
        while asyncio.get_event_loop().time() < end:
            line = await asyncio.wait_for(self.r.readline(), timeout)
            if not line:
                raise ConnectionError("Verbindung zu")
            text = line.decode(errors="replace").rstrip("\n")
            if text.startswith("evt "):
                self.events.append(json.loads(text[4:]))
                continue
            if text.startswith(prefix):
                return text[len(prefix):].strip()
        raise TimeoutError(prefix)


async def check(args):
    ctx = ssl._create_unverified_context() if args.insecure or not args.ca \
        else ssl.create_default_context(cafile=args.ca)
    if not args.insecure and args.ca:
        ctx.check_hostname = False
    r, w = await asyncio.open_connection(args.host, args.port, ssl=ctx)
    c = Conn(r, w)
    await c.send(f"auth {args.token}")
    if not (await c.wait("ok", 10)) is not None:
        raise SystemExit("auth fehlgeschlagen")

    sessions = json.loads(await c.wait("list", 10) or "[]") if False else None
    await c.send("sessions")
    sessions = json.loads(await c.wait("list", 10))
    if not sessions:
        raise SystemExit("kein Agent verbunden")
    sid = sessions[0]["id"]
    await c.send(f"use {sid}")
    await c.wait("ok", 10)
    print(f"Agent: {sid} {sessions[0]['addr']}")

    ok = {}

    # Verb
    await c.send("verb id -un")
    await c.wait("ok", 10)
    await c.pump(8)
    out = "".join(e.get("d", "") for e in c.events if e.get("t") == "out")
    ok["verb"] = bool(out.strip())
    print("verb:", out.strip()[:40] or "-")

    # Transfer
    data = os.urandom(4321)
    name = "c2check.bin"
    await c.send(f"put {name} {len(data)} {P.fnv64(data):016x}")
    await c.wait("ok", 10)
    for off in range(0, len(data), 1000):
        await c.send("put-data " + base64.b64encode(data[off:off + 1000]).decode())
    await c.send("put-end")
    res = await c.wait("ok", 30)
    ok["upload"] = res == str(len(data))

    c.xfer = bytearray()
    c.xfer_done.clear()
    await c.send(f"get {name}")
    deadline = asyncio.get_event_loop().time() + 60
    while not c.xfer_done.is_set() and asyncio.get_event_loop().time() < deadline:
        await c.pump(1)
    back = bytes(c.xfer or b"")
    c.xfer = None
    ok["download"] = back == data
    print(f"transfer: upload={len(data)}B download={len(back)}B "
          f"{'gleich' if ok['download'] else 'ABWEICHUNG'}")

    # SOCKS
    htd = tempfile.mkdtemp()
    open(os.path.join(htd, "x.txt"), "w").write("PIVOT-OK")
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "9997",
                            "--bind", "127.0.0.1"], cwd=htd,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await asyncio.sleep(0.8)
    try:
        port = await c.wait("ok", 10) if False else None
        await c.send("socks on 0")
        socks_port = int(await c.wait("ok", 10))
        proc = await asyncio.create_subprocess_exec(
            "curl", "-s", "--max-time", "25", "--socks5-hostname",
            f"127.0.0.1:{socks_port}", "http://127.0.0.1:9997/x.txt",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await proc.communicate()
        ok["socks"] = b"PIVOT-OK" in out
        await c.send("socks off")
        await c.wait("ok", 10)
        await c.pump(1.5)

        await c.send("fwd add 0 127.0.0.1:9997")
        bind = int((await c.wait("ok", 10)).split(" ")[1])
        proc = await asyncio.create_subprocess_exec(
            "curl", "-s", "--max-time", "25", f"http://127.0.0.1:{bind}/x.txt",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await proc.communicate()
        ok["forward"] = b"PIVOT-OK" in out
        await c.send(f"fwd del {bind}")
        await c.wait("ok", 10)

        await c.send("scan 127.0.0.1 9996,9997")
        await c.wait("ok", 10)
        await c.pump(10)
        open_hits = {(e["host"], e["port"]) for e in c.events
                     if e.get("t") == "scan" and e.get("open")}
        ok["scan"] = ("127.0.0.1", 9997) in open_hits
        print("socks:", ok["socks"], "forward:", ok["forward"], "scan:", ok["scan"])
    finally:
        srv.terminate()

    await c.send("quit")
    w.close()
    print("ERGEBNIS:", {k: ("OK" if v else "FEHLT") for k, v in ok.items()})
    return 0 if all(ok.values()) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8788)
    ap.add_argument("--token", required=True)
    ap.add_argument("--ca")
    ap.add_argument("--insecure", action="store_true")
    sys.exit(asyncio.run(check(ap.parse_args())))


if __name__ == "__main__":
    main()
