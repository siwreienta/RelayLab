import asyncio
import unittest
from types import SimpleNamespace
from relaylab.client import Client
from relaylab.codec import message, decode, key_for, stun
from relaylab.runner import run
from relaylab.safety import Gate
from test_safety_payload import FakeTime

SERVER = ("172.30.0.2", 3478)
PASSWORD = "1234567890abcdef"


class SimulatedLab:
    def __init__(self, mutate=False, omit_permission=False, no_delete=False):
        self.clients = {}
        self.next_port = 49160
        self.key = key_for("relaylab", "relaylab.local", PASSWORD)
        self.mutate, self.omit_permission, self.no_delete = mutate, omit_permission, no_delete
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
                elif req.message_method == stun.Method.CREATE_PERMISSION:
                    self.sim_permission = None if lab.omit_permission else req.attributes["XOR-PEER-ADDRESS"]
                    key = lab.key
                elif req.message_method == stun.Method.REFRESH:
                    lifetime = req.attributes["LIFETIME"]
                    if lifetime == 0 and lab.no_delete:
                        return
                    attrs, key = {"LIFETIME": lifetime}, lab.key
                    if lifetime == 0:
                        lab.clients.pop(self.relay, None)
                elif req.message_method == stun.Method.SEND:
                    peer = req.attributes["XOR-PEER-ADDRESS"]
                    target = lab.clients.get(peer)
                    if target is None or self.sim_permission != peer or target.sim_permission != self.relay:
                        return
                    data = req.attributes["DATA"]
                    if lab.mutate and self.name == "B":
                        data = data[:-1] + bytes([data[-1] ^ 1])
                    indication = message(stun.Method.DATA, stun.Class.INDICATION,
                                         {"XOR-PEER-ADDRESS": self.relay, "DATA": data})
                    asyncio.get_running_loop().call_soon(target.datagram_received, bytes(indication), SERVER)
                    return
                response = message(req.message_method, cls, attrs, key, req.transaction_id)
                asyncio.get_running_loop().call_soon(self.datagram_received, bytes(response), SERVER)
        return SimClient(*args)


def config(profile="smoke"):
    return SimpleNamespace(profile=profile, rate=5, work_seconds=60, payload_size=256,
                           echo_timeout=.01, cancel_after=.01, commit="unversioned")


class RunnerTests(unittest.IsolatedAsyncioTestCase):
    async def simulate(self, profile="smoke", **kwargs):
        clock = FakeTime()
        gate = Gate(clock=clock.clock, sleep=clock.sleep)
        lab = SimulatedLab(**kwargs)
        result = await run(config(profile), SERVER, "relaylab", PASSWORD, gate, lab.factory)
        return result, lab

    async def test_complete_smoke_two_sockets_relays_refresh_delete(self):
        report, lab = await self.simulate()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["echo_verified"], 6)
        self.assertEqual(report["allocated_total"], 4)
        self.assertEqual(report["deleted_confirmed"], 4)
        self.assertEqual(report["cleanup_unconfirmed"], 0)
        self.assertEqual(len(set(a["source_port"] for a in report["allocations"])), 4)
        self.assertEqual(len(set(tuple(a["relay"]) for a in report["allocations"])), 4)
        self.assertTrue(all(a["refreshes"] == 1 for a in report["allocations"]))
        self.assertTrue(all(d == SERVER for d in lab.destinations))
        self.assertEqual(lab.clients, {})

    async def test_ten_churn_cycles_and_balance(self):
        report, _ = await self.simulate("churn")
        self.assertEqual(report["cycles_success"], 10)
        self.assertEqual(report["echo_sent"], 50)
        self.assertEqual(report["echo_verified"], 50)
        self.assertEqual(report["allocated_total"], 20)
        self.assertEqual(report["deleted_confirmed"], 20)
        self.assertLess(report["observation_s"], 60)
        self.assertLessEqual(report["cleanup_elapsed_s"], 10)
        self.assertEqual(report["active_peak"], 2)

    async def test_modified_echo_reports_mismatch(self):
        report, _ = await self.simulate(mutate=True)
        self.assertEqual(report["echo_mismatch"], 6)
        self.assertEqual(report["echo_verified"], 0)
        self.assertEqual(report["status"], "failed")

    async def test_absent_permission_times_out(self):
        report, _ = await self.simulate(omit_permission=True)
        self.assertEqual(report["echo_timeout"], 6)
        self.assertEqual(report["deleted_confirmed"], 4)

    async def test_unconfirmed_cleanup_blocks_next_cycle(self):
        report, _ = await self.simulate(no_delete=True)
        self.assertEqual(report["cycles_started"], 1)
        self.assertEqual(report["cleanup_unconfirmed"], 2)
        self.assertEqual(report["stop_reason"], "cleanup_unconfirmed")

    async def test_controlled_stop_has_cancelled_echo_and_cleanup(self):
        report, _ = await self.simulate("stop", omit_permission=True)
        self.assertEqual(report["status"], "stopped")
        self.assertEqual(report["stop_reason"], "controlled_stop")
        self.assertEqual(report["cleanup_unconfirmed"], 0)
        self.assertEqual(report["echo_cancelled"], 1)
