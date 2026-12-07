import asyncio
import unittest
from unittest.mock import patch
from relaylab.safety import Gate, Stopped, check_target, check_relay
from relaylab.payload import EchoBook, make_payload, identity
from relaylab.runner import percentile


class FakeTime:
    def __init__(self):
        self.now = 0
    def clock(self):
        return self.now
    async def sleep(self, seconds):
        self.now += seconds


class Transport:
    def __init__(self):
        self.packets = []
    def sendto(self, data, addr):
        self.packets.append((data, addr))


class GateTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.time = FakeTime()
        self.gate = Gate(clock=self.time.clock, sleep=self.time.sleep)
        self.transport = Transport()

    async def send(self, phase="operation"):
        return await self.gate.send(self.transport, b"test", ("172.30.0.2", 3478), phase)

    async def test_no_burst_and_no_catchup(self):
        await self.send()
        await self.send()
        self.time.now += 3
        await self.send()
        await self.send("cleanup")
        times = [r["t_s"] for r in self.gate.timeline]
        self.assertTrue(all(b - a >= .2 - 1e-8 for a, b in zip(times, times[1:])))

    async def test_operation_budget_reserves_cleanup(self):
        self.gate.operations = 900
        with self.assertRaises(Stopped):
            await self.send()
        await self.send("cleanup")
        self.assertEqual(self.gate.cleanup_packets, 1)

    async def test_cleanup_budget(self):
        self.gate.cleanup_packets = 100
        with self.assertRaises(Stopped):
            await self.send("cleanup")

    async def test_stop_prevents_new_packets_allows_cleanup(self):
        self.gate.cancel("signal")
        with self.assertRaises(Stopped):
            await self.send()
        await self.send("cleanup")
        self.assertEqual(len(self.transport.packets), 1)

    async def test_deadlines(self):
        self.time.now = 60
        with self.assertRaises(Stopped):
            await self.send()
        self.time.now = 110
        with self.assertRaises(Stopped):
            await self.send("cleanup")

    async def test_packet_size_before_send(self):
        with self.assertRaises(ValueError):
            await self.gate.send(self.transport, bytes(1173), ("172.30.0.2", 3478))
        self.assertEqual(self.transport.packets, [])

    async def test_scheduler_oversleep_cannot_send_after_deadline(self):
        async def late_sleep(seconds):
            self.time.now += 111
        self.gate.sleep = late_sleep
        with self.assertRaises(Stopped):
            await self.send("cleanup")
        self.assertEqual(self.transport.packets, [])

    def test_parameters(self):
        for kwargs in ({"rate": 21}, {"rate": 0}, {"work_s": 61}, {"drain_s": 41}, {"cleanup_s": 11}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Gate(**kwargs)

    def test_public_and_mixed_dns_rejected(self):
        for addresses in (["8.8.8.8"], ["172.30.0.2", "8.8.8.8"]):
            with patch("socket.getaddrinfo", return_value=[(2, 2, 17, "", (ip, 3478)) for ip in addresses]):
                with self.assertRaises(ValueError):
                    check_target("coturn")
        with patch("socket.getaddrinfo", return_value=[(2, 2, 17, "", ("172.30.0.2", 3478))]):
            self.assertEqual(check_target("coturn"), ("172.30.0.2", 3478))

    def test_relay_acl(self):
        for addr in [("127.0.0.1", 49160), ("172.30.0.2", 3478), ("8.8.8.8", 49160)]:
            with self.assertRaises(ValueError):
                check_relay(addr)


class PayloadTests(unittest.TestCase):
    def setUp(self):
        self.p = make_payload(bytes(16), 1, 2, 256)
        self.book = EchoBook()
        self.ident = self.book.sent(self.p, 1)

    def test_random_body_and_length(self):
        q = make_payload(bytes(16), 1, 2, 256)
        self.assertEqual(len(q), 256)
        self.assertNotEqual(q, self.p)
        for size in (63, 513):
            with self.assertRaises(ValueError):
                make_payload(bytes(16), 0, 0, size)

    def test_exact_echo_latency_and_duplicate(self):
        self.book.receive(self.p, 1.01)
        self.book.receive(self.p, 1.02)
        self.assertEqual(self.book.records[self.ident]["status"], "verified")
        self.assertAlmostEqual(self.book.records[self.ident]["latency_ms"], 10)
        self.assertEqual(self.book.duplicate, 1)

    def test_body_mismatch(self):
        self.book.receive(self.p[:-1] + bytes([self.p[-1] ^ 1]), 1.1)
        self.assertEqual(self.book.records[self.ident]["status"], "mismatch")

    def test_foreign_cycle_id_and_request_id(self):
        self.book.receive(make_payload(bytes(16), 2, 2, 256), 1.1)
        self.book.receive(make_payload(bytes(16), 1, 2, 256), 1.2)
        self.assertEqual(self.book.foreign, 2)
        self.assertEqual(self.book.records[self.ident]["status"], "pending")

    def test_timeout_and_late_dont_increase_success(self):
        self.book.finish(self.ident, "timeout")
        self.book.receive(self.p, 2)
        self.assertEqual(self.book.late, 1)
        self.assertEqual(self.book.records[self.ident]["status"], "timeout")

    def test_payload_not_exported(self):
        self.assertNotIn("payload", self.book.export()[0])

    def test_nearest_rank_given_d3(self):
        self.assertEqual(percentile(list(range(1, 21)), .5), 10)
        self.assertEqual(percentile(list(range(1, 21)), .95), 19)
        self.assertIsNone(percentile([], .95))
