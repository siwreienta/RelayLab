import asyncio
import json
import os
import sys
from pathlib import Path
sys.path.insert(0, "/app/relaylab.pyz")
from relaylab.client import Client
from relaylab.safety import Gate, check_target


async def main():
    gate, events, used = Gate(), [], set()
    server = check_target("172.30.0.2")
    password = Path(os.environ["TURN_PASSWORD_FILE"]).read_text().strip()
    pair = [Client(n, server, gate, "relaylab", password, "relaylab.local", events, used) for n in ("A", "B")]
    a, b = pair
    result = {"kind": "real_coturn_negative", "no_permission": False, "with_permission": False}
    try:
        for client in pair:
            await client.open()
            await client.allocate()
        assert a.relay != b.relay and a.local[1] != b.local[1]


        a.peer, b.peer = b.relay, a.relay
        payload = os.urandom(256)
        await a.send_payload(payload)
        try:
            await asyncio.wait_for(b.incoming.get(), .75)
            raise AssertionError("data arrived without permission")
        except TimeoutError:
            result["no_permission"] = True
        await a.permission(b.relay)
        await b.permission(a.relay)
        payload = os.urandom(256)
        await a.send_payload(payload)
        data, _ = await asyncio.wait_for(b.incoming.get(), 2)
        assert data == payload
        await b.send_payload(data)
        echo, _ = await asyncio.wait_for(a.incoming.get(), 2)
        assert echo == payload
        result["with_permission"] = True
        await a.refresh()
        await b.refresh()
    finally:
        try:
            await asyncio.wait_for(asyncio.gather(*(c.delete() for c in pair)), 10)
        finally:
            result["allocations"] = [c.report() for c in pair]
            for client in pair:
                client.close()
            Path("/reports/negative.json").write_text(json.dumps(result, indent=2))
    assert all(c.deleted for c in pair), "cleanup unconfirmed"
    print("real coturn: permission negative, bidirectional data, Refresh and cleanup passed")


asyncio.run(main())
