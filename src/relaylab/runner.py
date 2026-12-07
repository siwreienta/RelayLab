import asyncio
import platform
from datetime import datetime, timezone
from . import __version__
from .client import Client, TurnError
from .safety import Gate, Stopped


async def run(config, server, username, password, gate=None, client_factory=Client):
    gate = gate or Gate(config.rate, config.work_seconds)
    events, used_ports = [], set()
    pair = [client_factory(name, server, gate, username, password, "relaylab.local", events, used_ports)
            for name in ("A", "B")]
    a, b = pair
    status, error = "running", None
    try:
        for client in pair:
            await client.open()
        if a.local[1] == b.local[1]:
            raise ValueError("client source ports must differ")
        for client in pair:
            await client.binding()
            await client.allocate()
        if a.relay == b.relay:
            raise ValueError("relay transport addresses must differ")
        status = "passed"
    except Stopped as exc:
        gate.cancel(str(exc))
        status, error = "stopped", type(exc).__name__
    except (TimeoutError, TurnError, ValueError, OSError) as exc:
        status = "failed"
        error = str(exc) if isinstance(exc, TurnError) else type(exc).__name__
    finally:
        cleanup_start = gate.clock()
        cleanup_left = min(gate.cleanup_s, gate.started + gate.work_s + gate.drain_s + gate.cleanup_s - gate.clock())
        try:
            if cleanup_left > 0:
                await asyncio.wait_for(asyncio.gather(*(client.delete() for client in pair)), cleanup_left)
        except (TimeoutError, OSError):
            pass
        finally:
            gate.cleanup_spent += gate.clock() - cleanup_start
            allocations = [client.report() for client in pair]
            for client in pair:
                client.close()
    unknown = sum(client.attempted and not client.deleted for client in pair)
    if unknown:
        status = "failed" if status != "stopped" else status
        error = error or "cleanup_unconfirmed"
    return {
        "version": __version__, "profile": "allocate", "status": status, "error": error,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {"python": platform.python_version(), "os": platform.platform(),
                        "commit": config.commit, "coturn": "coturn/coturn:4.6.3"},
        "allocated_total": sum(client.allocated for client in pair),
        "deleted_confirmed": sum(client.allocated and client.deleted for client in pair),
        "cleanup_unconfirmed": unknown, "client_sent_datagrams": len(gate.timeline),
        "operation_datagrams": gate.operations, "cleanup_datagrams": gate.cleanup_packets,
        "cleanup_elapsed_s": gate.cleanup_spent, "observation_s": gate.clock() - gate.started,
        "allocations": allocations, "transactions": events, "datagrams": gate.timeline,
    }
