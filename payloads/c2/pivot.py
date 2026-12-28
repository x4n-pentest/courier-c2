"""SOCKS5-Proxy und TCP-Port-Forwarding ueber eine Agent-Session (Pivot)."""
import asyncio
import socket
import struct


async def relay(hub, stream, reader, writer):
    """Bidirektionaler Durchlauf zwischen lokalem Socket und Agent-Stream."""

    async def to_client():
        while True:
            try:
                data = await asyncio.wait_for(stream.consumer.get(), 120)
            except asyncio.TimeoutError:
                continue
            if data is None:
                break
            writer.write(data)
            try:
                await writer.drain()
            except (ConnectionError, OSError):
                break
        try:
            writer.close()
        except Exception:
            pass

    async def to_agent():
        while True:
            data = await reader.read(4096)
            if not data:
                break
            hub.write_stream(stream, data)
        hub.close_stream(stream)

    tasks = [asyncio.create_task(to_client()), asyncio.create_task(to_agent())]
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for t in pending:
        t.cancel()


class SocksServer:
    """Minimaler SOCKS5-Server (nur CONNECT, ohne Auth) auf 127.0.0.1."""

    def __init__(self, hub, session, port=1080):
        self.hub, self.session = hub, session
        self.want_port = port
        self.port = port
        self.server = None
        self.running = False

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", self.want_port)
        self.port = self.server.sockets[0].getsockname()[1]
        self.running = True

    async def stop(self):
        self.running = False
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readexactly(2), 10)
            if head[0] != 5:
                writer.close()
                return
            await reader.readexactly(head[1])
            writer.write(b"\x05\x00")
            await writer.drain()

            req = await asyncio.wait_for(reader.readexactly(4), 10)
            if req[1] != 1:                       # nur CONNECT
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                writer.close()
                return
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                n = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(n)).decode(errors="replace")
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                writer.close()
                return
            port = struct.unpack(">H", await reader.readexactly(2))[0]

            try:
                st = await self.hub.open_stream(self.session, 1, f"{host}:{port}", 20)
            except Exception:
                writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                writer.close()
                return

            self.hub.publish(t="pivot", kind="socks", target=f"{host}:{port}")
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await relay(self.hub, st, reader, writer)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            try:
                writer.close()
            except Exception:
                pass


class Forward:
    """127.0.0.1:<port> -> <target> ueber den Agenten."""

    def __init__(self, hub, session, bind_port, target):
        self.hub, self.session = hub, session
        self.want_port, self.target = bind_port, target
        self.bind_port = bind_port
        self.server = None
        self.running = False

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", self.want_port)
        self.bind_port = self.server.sockets[0].getsockname()[1]
        self.running = True

    async def stop(self):
        self.running = False
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def handle(self, reader, writer):
        try:
            st = await self.hub.open_stream(self.session, 1, self.target, 20)
        except Exception:
            writer.close()
            return
        self.hub.publish(t="pivot", kind="forward", target=self.target)
        await relay(self.hub, st, reader, writer)
