import hashlib
import secrets
import struct

HEADER = struct.Struct("!4sB16sII16s")
MAGIC = b"RLY1"


def make_payload(run_id, cycle, sequence, size):
    if not 64 <= size <= 512:
        raise ValueError("payload size must be 64..512 bytes, including lab header")
    return HEADER.pack(MAGIC, 1, run_id, cycle, sequence, secrets.token_bytes(16)) + secrets.token_bytes(size - HEADER.size)


def identity(data):
    if len(data) < HEADER.size:
        raise ValueError("short payload")
    magic, request, run, cycle, seq, request_id = HEADER.unpack_from(data)
    if magic != MAGIC or request != 1:
        raise ValueError("invalid request marker")
    return run, cycle, seq, request_id


def digest(data):
    return hashlib.sha256(data).hexdigest()


class EchoBook:

    def __init__(self):
        self.records = {}
        self.duplicate = self.foreign = self.late = 0

    def sent(self, payload, when):
        ident = identity(payload)
        self.records[ident] = {"payload": payload, "sent_at": when, "status": "pending",
                               "cycle": ident[1], "sequence": ident[2], "id": ident[3].hex(),
                               "sha256": digest(payload), "bytes": len(payload), "latency_ms": None}
        return ident

    def receive(self, data, when):
        try:
            ident = identity(data)
        except ValueError:
            self.foreign += 1
            return None
        rec = self.records.get(ident)
        if rec is None:
            self.foreign += 1
            return None
        if rec["status"] != "pending":
            if rec["status"] in ("verified", "mismatch"):
                self.duplicate += 1
            else:
                self.late += 1
            return None
        if data == rec["payload"]:
            rec["status"] = "verified"
            rec["latency_ms"] = (when - rec["sent_at"]) * 1000
        else:
            rec["status"] = "mismatch"
        return ident

    def finish(self, ident, status):
        if self.records[ident]["status"] == "pending":
            self.records[ident]["status"] = status

    def export(self):
        return [{k: v for k, v in r.items() if k != "payload"} for r in self.records.values()]
