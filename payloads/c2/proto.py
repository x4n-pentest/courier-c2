"""Courier-v2-Wire-Protokoll.

Ein Frame: 15 Byte Header + Nutzlast (max 1200). Alle Zahlen big-endian.

   0  1  Magic "CR"
   2    Typ
   3    sid   (0 = Kontrolle, 1..64 = Stream)
   4    Flags (F_START/F_LAST fuer Dateitransfer)
   5-6  Sequenz
   7-8  ACK (hoechste durchgehend empfangene Sequenz)
   9-12 Tag  = FNV1a32(Token || Sequenz)
   13-14 Laenge
"""
import struct

MAGIC = b"CR"
VERSION = 2

T_HELLO, T_ACKHELLO, T_DATA, T_OUT, T_ACK, T_PING, T_PONG, T_BYE, \
    T_OPEN, T_OPENOK, T_OPENERR, T_STREAM, T_CLOSE = range(1, 14)

K_PTY, K_TCP = 0, 1

F_START, F_LAST = 1, 2

HDR = struct.Struct(">2sBBBHHIH")
MAX_BODY = 1200
RETRY = 0.3
MAX_TRIES = 6
PING = 1.5
DEAD = 12.0
TTL = 30.0
WINDOW = 8
MAX_SID = 64


def fnv32(data, seed=0x811C9DC5):
    h = seed
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def fnv64(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def tag_for(token, seq):
    return fnv32(struct.pack(">I", token) + struct.pack(">H", seq))


class Frame:
    __slots__ = ("type", "sid", "flags", "seq", "ack", "tag", "body")

    def __init__(self, type, sid=0, flags=0, seq=0, ack=0, tag=0, body=b""):
        self.type, self.sid, self.flags = type, sid, flags
        self.seq, self.ack, self.tag, self.body = seq, ack, tag, body

    def pack(self):
        return HDR.pack(MAGIC, self.type, self.sid, self.flags, self.seq,
                        self.ack, self.tag, len(self.body)) + self.body

    @staticmethod
    def unpack(raw):
        if len(raw) < HDR.size:
            return None
        magic, typ, sid, flags, seq, ack, tag, ln = HDR.unpack(raw[:HDR.size])
        if magic != MAGIC or len(raw) < HDR.size + ln:
            return None
        return Frame(typ, sid, flags, seq, ack, tag, raw[HDR.size:HDR.size + ln])


def hello_body(cid, meta):
    """HELLO mit Agent-Metadaten: Version, ID, host/hostname/user/os/arch (NUL-getrennt)."""
    return bytes([VERSION]) + cid + b"\x00".join(
        meta.get(k, "").encode()[:120] for k in ("host", "user", "os", "arch")) + b"\x00"
