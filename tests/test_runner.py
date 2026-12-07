import asyncio
import unittest
from types import SimpleNamespace
from relaylab.client import Client
from relaylab.codec import message, decode, key_for, stun
from relaylab.runner import run
from relaylab.safety import Gate
from test_safety import FakeTime

SERVER = ("172.30.0.2", 3478)
PASSWORD = "1234567890abcdef"


class SimulatedLab:
    def __init__(self, no_delete=False):
        self.clients = {}
        self.next_port = 49160
        self.key = key_for("relaylab", "relaylab.local", PASSWORD)
        self.no_delete = no_delete
        self.destinations = []

    def factory(self, *args):
        lab = self
        class SimClient(Client):
            async def open(self):
                self.local = ("172.30.0.3", 50000 + len(self.used_ports))
                self.used_ports.add(self.local[1])
                self.transport = self
            def close(self):
                pass
            def sendto(self, raw, addr):
                lab.destinations.append(addr)
                req = decode(raw)
                attrs, cls, key = {}, stun.Class.RESPONSE, None
                if req.message_method == stun.Method.BINDING:
                    attrs = {"XOR-MAPPED-ADDRESS": self.local}
                elif req.message_method == stun.Method.ALLOCATE:
                    if "NONCE" not in req.attributes:
                        cls = stun.Class.ERROR
                        attrs = {"ERROR-CODE": (401, "Unauthorized"), "REALM": "relaylab.local", "NONCE": b"n"}
                    else:
                        relay = (SERVER[0], lab.next_port)
                        lab.next_port += 1
                        lab.clients[relay] = self
                        attrs = {"XOR-MAPPED-ADDRESS": self.local, "XOR-RELAYED-ADDRESS": relay, "LIFETIME": 120}
                        key = lab.key
                elif req.message_method == stun.Method.REFRESH:
                    lifetime = req.attributes["LIFETIME"]
                    if lifetime == 0 and lab.no_delete:
                        return
                    attrs, key = {"LIFETIME": lifetime}, lab.key
                    if lifetime == 0:
                        lab.clients.pop(self.relay, None)
                response = message(req.message_method, cls, attrs, key, req.transaction_id)
                asyncio.get_running_loop().call_soon(self.datagram_received, bytes(response), SERVER)
        return SimClient(*args)


def config():
    return SimpleNamespace(profile="allocate", rate=5, work_seconds=60, commit="unversioned")


class RunnerTests(unittest.IsolatedAsyncioTestCase):
    async def simulate(self, **kwargs):
        clock = FakeTime()
        gate = Gate(clock=clock.clock, sleep=clock.sleep)
        lab = SimulatedLab(**kwargs)
        result = await run(config(), SERVER, "relaylab", PASSWORD, gate, lab.factory)
        return result, lab

    async def test_two_allocations_distinct_ports_and_confirmed_delete(self):
        report, lab = await self.simulate()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["allocated_total"], 2)
        self.assertEqual(report["deleted_confirmed"], 2)
        self.assertEqual(report["cleanup_unconfirmed"], 0)
        self.assertEqual(len(set(a["source_port"] for a in report["allocations"])), 2)
        self.assertEqual(len(set(tuple(a["relay"]) for a in report["allocations"])), 2)
        self.assertTrue(all(d == SERVER for d in lab.destinations))
        self.assertEqual(lab.clients, {})
        self.assertFalse(any(t["method"] in ("CREATE_PERMISSION", "SEND") for t in report["transactions"]))

    async def test_cleanup_without_ack_is_reported_as_failure(self):
        report, _ = await self.simulate(no_delete=True)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["cleanup_unconfirmed"], 2)
        self.assertEqual(report["deleted_confirmed"], 0)
