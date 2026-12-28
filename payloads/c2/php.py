"""HTTP-Transport ueber ein PHP-Mailboxskript (z. B. auf gemietetem Webspace).

Agent und C2 sprechen nie direkt miteinander: beide legen Frames in zwei Queues
(`up` = Agent->C2, `down` = C2->Agent) und holen sie per Long-Poll ab.

Adressierung: der Hub bekommt pro Agent die Pseudo-Adresse ("php:<sid>", 0).
"""
import asyncio
import struct

from . import proto as P

PULL_WAIT = 20          # Sekunden Long-Poll
LIST_MS = 0.6
MAX_PARALLEL = 32


class PhpTransport:
    name = "php"
    retry = 2.0              # HTTP-RTT im Sekundenbereich: langsamer nachfassen
    tries = 10

    def __init__(self, hub, base_url, key):
        self.hub = hub
        self.base = base_url.rstrip("/")
        self.key = key
        self.addrs = {}          # sid -> addr tuple
        self.outq = {}           # sid -> bytearray
        self.session = None
        self.task = None
        self.running = False

    # ---------- Lifecycle ----------
    async def start(self):
        import aiohttp
        self.session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=PULL_WAIT + 15))
        self.running = True
        await self._probe()
        self.task = asyncio.create_task(self._loop())

    async def stop(self):
        self.running = False
        if self.task:
            self.task.cancel()
        if self.session:
            await self.session.close()

    async def _probe(self):
        try:
            async with self.session.get(self.base, params={"a": "ping", "k": self.key,
                                                           "sid": "0000"}) as r:
                if (await r.text()).strip() != "ok":
                    raise RuntimeError("Proxy antwortet nicht wie erwartet")
        except Exception as exc:
            raise RuntimeError(f"PHP-Proxy nicht erreichbar: {exc}")

    # ---------- Senden ----------
    def addr_for(self, sid):
        return self.addrs.setdefault(sid, (f"php:{sid}", 0))

    def sid_for(self, addr):
        host = addr[0] if isinstance(addr, tuple) else str(addr)
        return host.split(":", 1)[1] if ":" in host else host

    def send(self, data, addr):
        sid = self.sid_for(addr)
        self.outq.setdefault(sid, bytearray()).extend(data)

    def reset(self, addr):
        """Frischer Handshake: alte down-Frames dieser sid verwerfen."""
        sid = self.sid_for(addr)
        self.outq[sid] = bytearray()
        asyncio.ensure_future(self._clear(sid))

    async def _clear(self, sid):
        try:
            async with self.session.get(self.base, params={
                    "a": "clear", "k": self.key, "sid": sid, "dir": "down"}) as r:
                await r.read()
            print(f'[php] clear {sid}', flush=True)
        except (asyncio.TimeoutError, OSError, Exception):
            pass

    # ---------- Holen ----------
    async def _list(self):
        async with self.session.get(self.base, params={"a": "list", "k": self.key,
                                                       "sid": "0000"}) as r:
            text = await r.text()
        return [s for s in text.split() if s]

    async def _pull(self, sid):
        try:
            async with self.session.get(self.base, params={
                    "a": "pull", "k": self.key, "sid": sid, "dir": "up",
                    "t": PULL_WAIT}) as r:
                if r.status != 200:
                    return
                data = await r.read()
                if data:
                    print(f'[php] pull {sid} {len(data)}', flush=True)
        except (asyncio.TimeoutError, OSError, Exception):
            return
        self._feed(data, self.addr_for(sid))

    def _feed(self, data, addr):
        off = 0
        while off + P.HDR.size <= len(data):
            ln = struct.unpack(">H", data[off + 13:off + 15])[0]
            if off + P.HDR.size + ln > len(data):
                break
            frame = data[off:off + P.HDR.size + ln]
            asyncio.ensure_future(self.hub.on_datagram(frame, addr))
            off += P.HDR.size + ln

    async def _push(self, sid):
        buf = self.outq.get(sid)
        if not buf:
            return
        chunk = bytes(buf[:4000])
        print(f'[php] push {sid} {len(chunk)}', flush=True)
        del buf[:len(chunk)]
        try:
            async with self.session.post(self.base, params={
                    "a": "push", "k": self.key, "sid": sid, "dir": "down"},
                    data=chunk) as r:
                if r.status != 200:
                    buf[:0] = chunk            # erneut versuchen
        except (asyncio.TimeoutError, OSError, Exception):
            buf[:0] = chunk

    async def _loop(self):
        known = set()
        while self.running:
            try:
                sids = set(await self._list()) | set(self.outq)
            except Exception:
                sids = set(self.outq)
            for sid in sids - known:
                self.addr_for(sid)
                asyncio.create_task(self._puller(sid))
                asyncio.create_task(self._pusher(sid))
            known |= sids
            await asyncio.sleep(LIST_MS)

    async def _pusher(self, sid):
        while self.running:
            if sid in self.outq and self.outq[sid]:
                await self._push(sid)
                await asyncio.sleep(0.02)
            else:
                await asyncio.sleep(0.2)

    async def _puller(self, sid):
        while self.running:
            await self._pull(sid)
            await asyncio.sleep(0.05)
