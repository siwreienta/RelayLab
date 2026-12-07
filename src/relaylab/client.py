import asyncio
import socket
import struct
from .codec import decode, key_for, message, stun
from .safety import Stopped, check_relay


class TurnError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(f"TURN error {code}")


class Client(asyncio.DatagramProtocol):
    def __init__(self, name, server, gate, username, password, realm, events, used_ports):
        self.name, self.server, self.gate = name, server, gate
        self.username, self.password, self.realm = username, password, realm
        self.events, self.used_ports = events, used_ports
        self.key = self.nonce = self.transport = self.local = self.peer = self.relay = None
        self.pending = {}
        self.incoming = asyncio.Queue(maxsize=256)
        self.invalid = self.foreign = self.late = 0
        self.attempted = self.allocated = self.deleted = False
        self.lifetime = None
        self.lifetime_at = None
        self.refreshes = 0
        self.cleanup_status = "not_needed"
        self.last_error = None

    async def open(self):

        for _ in range(100):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("0.0.0.0", 0))
            port = sock.getsockname()[1]
            if port not in self.used_ports:
                self.used_ports.add(port)
                sock.setblocking(False)
                await asyncio.get_running_loop().create_datagram_endpoint(lambda: self, sock=sock)
                self.local = self.transport.get_extra_info("sockname")
                return
            sock.close()
        raise RuntimeError("could not obtain a new UDP source port")

    def connection_made(self, transport):
        self.transport = transport

    def error_received(self, exc):
        self.last_error = type(exc).__name__

    def datagram_received(self, data, addr):
        if addr != self.server:
            self.foreign += 1
            return
        try:
            tid = data[8:20]
            pending = self.pending.get(tid)
            msg = decode(data)
            if pending and pending[1] is not None:
                challenge = (msg.message_class == stun.Class.ERROR and
                             msg.attributes.get("ERROR-CODE", (None,))[0] in (401, 438))


                if not challenge or "MESSAGE-INTEGRITY" in msg.attributes:
                    msg = decode(data, pending[1])
            if msg.message_class == stun.Class.INDICATION and msg.message_method == stun.Method.DATA:
                if self.peer is None or msg.attributes.get("XOR-PEER-ADDRESS") != self.peer:
                    self.foreign += 1
                    return
                payload = msg.attributes.get("DATA")
                if not isinstance(payload, bytes) or len(payload) > 512:
                    self.invalid += 1
                    return
                self.incoming.put_nowait((payload, self.gate.clock()))
                return
            if pending is None:
                self.late += 1
                return
            method, key, future = pending
            if msg.message_method != method or msg.message_class not in (stun.Class.RESPONSE, stun.Class.ERROR):
                self.invalid += 1
                return
            if future.done():
                self.late += 1
                return
            future.set_result(msg)
        except (ValueError, KeyError, struct.error, UnicodeError, asyncio.QueueFull):
            self.invalid += 1

    async def transaction(self, msg, key=None, phase="operation"):
        future = asyncio.get_running_loop().create_future()
        self.pending[msg.transaction_id] = (msg.message_method, key, future)
        stop_wait = None
        try:

            tries = 2 if phase == "cleanup" else 3
            for attempt in range(tries):
                await self.gate.send(self.transport, bytes(msg), self.server, phase)
                self.events.append({"client": self.name, "method": msg.message_method.name,
                                    "class": "REQUEST", "transaction_id": msg.transaction_id.hex(),
                                    "attempt": attempt + 1, "phase": phase})
                waiting = [future]
                if phase != "cleanup":
                    stop_wait = asyncio.create_task(self.gate.stop.wait())
                    waiting.append(stop_wait)
                done, _ = await asyncio.wait(waiting, timeout=0.5 * (2 ** attempt),
                                             return_when=asyncio.FIRST_COMPLETED)
                if stop_wait is not None:
                    stop_wait.cancel()
                    await asyncio.gather(stop_wait, return_exceptions=True)
                    stop_wait = None
                if future in done:
                    response = future.result()
                    code = response.attributes.get("ERROR-CODE", (None,))[0]
                    self.events.append({"client": self.name, "method": response.message_method.name,
                                        "class": response.message_class.name,
                                        "transaction_id": msg.transaction_id.hex(), "code": code})
                    if response.message_class == stun.Class.ERROR and code is None:
                        raise ValueError("ERROR response without ERROR-CODE")
                    if code == 300 or "ALTERNATE-SERVER" in response.attributes:
                        raise ValueError("redirect is forbidden")
                    return response
                if phase != "cleanup" and self.gate.stop.is_set():
                    raise Stopped(self.gate.reason or "cancelled")
            raise TimeoutError("STUN transaction timeout")
        finally:
            self.pending.pop(msg.transaction_id, None)
            if stop_wait is not None:
                stop_wait.cancel()
            if not future.done():
                future.cancel()

    async def request(self, method, attrs=None, phase="operation"):
        if self.key is None or self.nonce is None:
            raise ValueError("no authenticated session")
        for stale_attempt in range(2):
            auth = dict(attrs or {})
            auth.update({"USERNAME": self.username, "REALM": self.realm, "NONCE": self.nonce})
            response = await self.transaction(message(method, attrs=auth, key=self.key), self.key, phase)
            if response.message_class == stun.Class.RESPONSE:
                return response
            code = response.attributes["ERROR-CODE"][0]
            if code == 438 and stale_attempt == 0:
                if response.attributes.get("REALM", self.realm) != self.realm:
                    raise ValueError("realm changed")
                nonce = response.attributes.get("NONCE")
                if not nonce or len(nonce) > 256:
                    raise ValueError("missing/oversized stale nonce")
                self.nonce = nonce
                continue
            raise TurnError(code)
        raise RuntimeError("unreachable")

    async def binding(self):
        response = await self.transaction(message(stun.Method.BINDING))
        if response.message_class != stun.Class.RESPONSE or "XOR-MAPPED-ADDRESS" not in response.attributes:
            raise ValueError("Binding diagnostic failed")

    async def allocate(self):
        self.attempted = True
        response = await self.transaction(message(stun.Method.ALLOCATE, attrs={"REQUESTED-TRANSPORT": 17 << 24}))
        if response.message_class != stun.Class.ERROR or response.attributes.get("ERROR-CODE", (0,))[0] != 401:
            raise ValueError("expected a long-term 401 challenge")
        if response.attributes.get("REALM") != self.realm:
            raise ValueError("unexpected realm")
        self.nonce = response.attributes.get("NONCE")
        if not self.nonce or len(self.nonce) > 256:
            raise ValueError("missing/oversized nonce")
        self.key = key_for(self.username, self.realm, self.password)
        response = await self.request(stun.Method.ALLOCATE, {"REQUESTED-TRANSPORT": 17 << 24, "LIFETIME": 120})
        relay = response.attributes.get("XOR-RELAYED-ADDRESS")
        if relay is None or "XOR-MAPPED-ADDRESS" not in response.attributes:
            raise ValueError("missing allocation address")
        check_relay(relay)
        self.relay = relay
        self.set_lifetime(response)
        self.allocated = True

    def set_lifetime(self, response):
        lifetime = response.attributes.get("LIFETIME")
        if not isinstance(lifetime, int) or lifetime <= 0:
            raise ValueError("missing/invalid server lifetime")
        self.lifetime, self.lifetime_at = lifetime, self.gate.clock()

    async def permission(self, peer):
        check_relay(peer)
        if peer == self.relay:
            raise ValueError("own relay is not a peer")
        await self.request(stun.Method.CREATE_PERMISSION, {"XOR-PEER-ADDRESS": peer})
        self.peer = peer

    async def send_payload(self, data, phase="operation"):
        if self.peer is None:
            raise ValueError("peer permission not configured")

        msg = message(stun.Method.SEND, stun.Class.INDICATION,
                      {"XOR-PEER-ADDRESS": self.peer, "DATA": data})
        return await self.gate.send(self.transport, bytes(msg), self.server, phase)

    async def refresh(self):
        response = await self.request(stun.Method.REFRESH, {"LIFETIME": 120})
        self.set_lifetime(response)
        self.refreshes += 1

    async def delete(self):
        if not self.attempted:
            return
        self.cleanup_status = "cleanup_unconfirmed"
        if self.key is None:
            return
        try:
            response = await self.request(stun.Method.REFRESH, {"LIFETIME": 0}, phase="cleanup")
            if response.attributes.get("LIFETIME") == 0:
                self.deleted = True
        except TurnError as exc:
            self.deleted = exc.code == 437
        except (TimeoutError, Stopped, ValueError, OSError):
            pass
        if self.deleted:
            self.cleanup_status = "deleted_confirmed"

    def report(self):
        remaining = None if self.lifetime is None else max(
            0, self.lifetime - (self.gate.clock() - self.lifetime_at))
        return {"client": self.name, "source_port": self.local[1] if self.local else None,
                "relay": self.relay, "attempted": self.attempted, "allocated": self.allocated,
                "deleted_confirmed": self.deleted, "cleanup": self.cleanup_status,
                "server_lifetime_s": self.lifetime, "remaining_lifetime_estimate_s": remaining,
                "refreshes": self.refreshes, "invalid": self.invalid, "foreign": self.foreign,
                "late_control": self.late}

    def close(self):
        if self.transport:
            self.transport.close()
