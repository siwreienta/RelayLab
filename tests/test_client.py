import asyncio
import unittest
from relaylab.client import Client, TurnError
from relaylab.codec import decode, message, stun, key_for
from relaylab.safety import Gate
from relaylab.payload import make_payload
from relaylab.runner import respond
from test_safety_payload import FakeTime

SERVER = ("172.30.0.2", 3478)
PASSWORD = "1234567890abcdef"


class MockTransport:
    def __init__(self, client, handler):
        self.client, self.handler, self.sent = client, handler, []
    def sendto(self, raw, addr):
        msg = decode(raw)
        self.sent.append(msg)
        response = self.handler(msg)
        if response:
            asyncio.get_running_loop().call_soon(self.client.datagram_received, bytes(response), addr)


def reply(req, cls=stun.Class.RESPONSE, attrs=None, key=None):
    return message(req.message_method, cls, attrs, key, req.transaction_id)


class ClientTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.time = FakeTime()
        self.gate = Gate(rate=20, clock=self.time.clock, sleep=self.time.sleep)
        self.client = Client("A", SERVER, self.gate, "relaylab", PASSWORD, "relaylab.local", [], set())
        self.key = key_for("relaylab", "relaylab.local", PASSWORD)

    async def test_401_authenticated_allocate_new_transaction_id(self):
        def handler(req):
            if "NONCE" not in req.attributes:
                return reply(req, stun.Class.ERROR, {"ERROR-CODE": (401, "Unauthorized"), "REALM": "relaylab.local", "NONCE": b"n"})
            return reply(req, attrs={"XOR-RELAYED-ADDRESS": ("172.30.0.2", 49160),
                                     "XOR-MAPPED-ADDRESS": ("172.30.0.3", 50000), "LIFETIME": 120}, key=self.key)
        self.client.transport = MockTransport(self.client, handler)
        await self.client.allocate()
        sent = self.client.transport.sent
        self.assertNotEqual(sent[0].transaction_id, sent[1].transaction_id)
        self.assertIn("MESSAGE-INTEGRITY", sent[1].attributes)
        self.assertTrue(self.client.allocated)
        self.assertEqual(self.client.lifetime, 120)

    async def test_438_only_one_retry(self):
        self.client.key, self.client.nonce = self.key, b"old"
        def handler(req):
            return reply(req, stun.Class.ERROR, {"ERROR-CODE": (438, "Stale Nonce"),
                                                "REALM": "relaylab.local", "NONCE": b"new"}, self.key)
        self.client.transport = MockTransport(self.client, handler)
        with self.assertRaises(TurnError) as result:
            await self.client.refresh()
        self.assertEqual(result.exception.code, 438)
        sent = self.client.transport.sent
        self.assertEqual(len(sent), 2)
        self.assertNotEqual(sent[0].transaction_id, sent[1].transaction_id)
        self.assertEqual(sent[1].attributes["NONCE"], b"new")

    async def test_signed_refresh_actual_lifetime(self):
        self.client.key, self.client.nonce = self.key, b"n"
        self.client.transport = MockTransport(self.client, lambda req: reply(req, attrs={"LIFETIME": 73}, key=self.key))
        await self.client.refresh()
        self.assertEqual(self.client.lifetime, 73)
        self.assertEqual(self.client.refreshes, 1)

    async def test_unsigned_438_challenge_then_signed_success(self):
        self.client.key, self.client.nonce = self.key, b"old"
        def handler(req):
            if req.attributes["NONCE"] == b"old":
                return reply(req, stun.Class.ERROR, {"ERROR-CODE": (438, "Stale Nonce"),
                                                    "REALM": "relaylab.local", "NONCE": b"new"})
            return reply(req, attrs={"LIFETIME": 90}, key=self.key)
        self.client.transport = MockTransport(self.client, handler)
        await self.client.refresh()
        self.assertEqual(self.client.lifetime, 90)
        self.assertEqual(len(self.client.transport.sent), 2)

    async def test_udp_retransmit_preserves_transaction_id(self):
        calls = []
        def handler(req):
            calls.append(req.transaction_id)
            return reply(req, attrs={"XOR-MAPPED-ADDRESS": ("172.30.0.3", 50000)}) if len(calls) == 2 else None
        self.client.transport = MockTransport(self.client, handler)
        await self.client.binding()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])

    async def test_delete_437_means_absent(self):
        self.client.key, self.client.nonce, self.client.attempted = self.key, b"n", True
        self.client.transport = MockTransport(self.client, lambda req: reply(
            req, stun.Class.ERROR, {"ERROR-CODE": (437, "Mismatch")}, self.key))
        await self.client.delete()
        self.assertTrue(self.client.deleted)

    async def test_unconfirmed_cleanup(self):
        self.client.attempted = True
        await self.client.delete()
        self.assertEqual(self.client.cleanup_status, "cleanup_unconfirmed")
        self.assertFalse(self.client.deleted)

    async def test_correlation_source_tid_method_class_and_integrity(self):
        req = message(stun.Method.REFRESH)
        future = asyncio.get_running_loop().create_future()
        self.client.pending[req.transaction_id] = (stun.Method.REFRESH, self.key, future)
        signed = bytes(reply(req, attrs={"LIFETIME": 120}, key=self.key))
        self.client.datagram_received(signed, ("8.8.8.8", 3478))
        self.client.datagram_received(bytes(message(stun.Method.REFRESH, stun.Class.RESPONSE,
                                                   {"LIFETIME": 120}, self.key)), SERVER)
        self.client.datagram_received(bytes(message(stun.Method.ALLOCATE, stun.Class.RESPONSE,
                                                   {"LIFETIME": 120}, self.key, req.transaction_id)), SERVER)
        self.client.datagram_received(bytes(reply(req, attrs={"LIFETIME": 120})), SERVER)
        self.assertFalse(future.done())
        self.client.datagram_received(signed, SERVER)
        self.assertTrue(future.done())

    async def test_data_wrong_peer_rejected(self):
        self.client.peer = ("172.30.0.2", 49161)
        raw = bytes(message(stun.Method.DATA, stun.Class.INDICATION,
                            {"XOR-PEER-ADDRESS": ("172.30.0.2", 49162), "DATA": b"x"}))
        self.client.datagram_received(raw, SERVER)
        self.assertTrue(self.client.incoming.empty())

    async def test_redirect_rejected(self):
        self.client.transport = MockTransport(self.client, lambda req: reply(
            req, stun.Class.ERROR, {"ERROR-CODE": (300, "Redirect"), "ALTERNATE-SERVER": ("8.8.8.8", 3478)}))
        with self.assertRaises(ValueError):
            await self.client.binding()

    async def test_only_b_echoes_once(self):
        self.client.peer = ("172.30.0.2", 49161)
        self.client.transport = MockTransport(self.client, lambda req: None)
        data = make_payload(bytes(16), 0, 0, 256)
        diag = {"foreign_payload": 0, "request_duplicate": 0}
        task = asyncio.create_task(respond(self.client, bytes(16), 0, 5, self.gate, diag))
        await self.client.incoming.put((data, 0))
        await self.client.incoming.put((data, 0))
        await asyncio.sleep(.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self.assertEqual(len(self.client.transport.sent), 1)
        self.assertEqual(self.client.transport.sent[0].attributes["DATA"], data)
        self.assertEqual(diag["request_duplicate"], 1)
