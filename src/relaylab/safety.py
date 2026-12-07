import asyncio
import ipaddress
import socket
import time

LAB_IP = "172.30.0.2"
LAB_SUBNET = "172.30.0.0/24"


class Stopped(Exception):
    pass


def check_target(host, expected_ip=LAB_IP):

    if expected_ip != LAB_IP:
        raise ValueError("only the supplied isolated Docker lab is allowed")
    addresses = {x[4][0] for x in socket.getaddrinfo(
        host, 3478, socket.AF_INET, socket.SOCK_DGRAM)}
    if addresses != {expected_ip}:
        raise ValueError("DNS/address is outside the pinned Docker lab")
    ip = ipaddress.ip_address(expected_ip)
    if ip not in ipaddress.ip_network(LAB_SUBNET) or ip.is_multicast:
        raise ValueError("forbidden target")
    return (expected_ip, 3478)


def check_relay(address):
    if address[0] != LAB_IP or not 49160 <= address[1] <= 49179:
        raise ValueError("relay outside the local coturn address/port range")


class Gate:

    def __init__(self, rate=5, work_s=60, drain_s=40, cleanup_s=10,
                 clock=time.monotonic, sleep=asyncio.sleep):
        if not 0 < rate <= 20 or not 0 < work_s <= 60:
            raise ValueError("rate/work limit")
        if not 0 <= drain_s <= 40 or not 0 < cleanup_s <= 10:
            raise ValueError("drain/cleanup limit")
        self.rate, self.work_s, self.drain_s, self.cleanup_s = rate, work_s, drain_s, cleanup_s
        self.clock, self.sleep = clock, sleep
        self.started = clock()
        self.next_send = self.started
        self.lock = asyncio.Lock()
        self.stop = asyncio.Event()
        self.reason = None
        self.operations = self.cleanup_packets = 0
        self.cleanup_spent = 0.0
        self.timeline = []

    def cancel(self, reason):
        self.reason = self.reason or reason
        self.stop.set()

    def work_allowed(self):
        return not self.stop.is_set() and self.clock() < self.started + self.work_s

    async def send(self, transport, data, address, phase="operation"):
        if len(data) + 28 > 1200:
            raise ValueError("IPv4+UDP+TURN packet exceeds 1200 bytes")
        async with self.lock:
            if phase == "cleanup":
                deadline = self.started + self.work_s + self.drain_s + self.cleanup_s
                if self.cleanup_packets >= 100:
                    raise Stopped("cleanup_budget")
            else:
                deadline = self.started + self.work_s
                if phase == "drain":
                    deadline += self.drain_s
                if self.operations >= 900:
                    self.cancel("operation_budget")
                    raise Stopped("operation_budget")
                if phase == "operation" and self.stop.is_set():
                    raise Stopped(self.reason or "cancelled")
            delay = max(0, self.next_send - self.clock())
            if self.clock() + delay >= deadline:
                self.cancel("deadline")
                raise Stopped("deadline")
            await self.sleep(delay)
            if self.clock() >= deadline:
                self.cancel("deadline")
                raise Stopped("deadline")
            if phase == "operation" and (self.stop.is_set() or not self.work_allowed()):
                raise Stopped(self.reason or "deadline")
            now = self.clock()
            transport.sendto(data, address)
            self.next_send = now + 1 / self.rate
            if phase == "cleanup":
                self.cleanup_packets += 1
            else:
                self.operations += 1
            self.timeline.append({"t_s": now - self.started, "phase": phase, "bytes": len(data)})
            return now
