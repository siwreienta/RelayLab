import asyncio
import math
import platform
import secrets
from datetime import datetime, timezone
from . import __version__
from .client import Client, TurnError
from .payload import EchoBook, make_payload, identity
from .safety import Gate, Stopped


def percentile(values, p):
    return sorted(values)[math.ceil(len(values) * p) - 1] if values else None


async def respond(client, run_id, cycle, count, gate, diagnostics):
    seen = set()
    while True:
        data, _ = await client.incoming.get()
        try:
            ident = identity(data)
            if ident[0] != run_id or ident[1] != cycle or not 0 <= ident[2] < count:
                diagnostics["foreign_payload"] += 1
                continue
            if ident in seen:
                diagnostics["request_duplicate"] += 1
                continue
            seen.add(ident)

            await client.send_payload(data, "drain" if not gate.work_allowed() else "operation")
        except ValueError:
            diagnostics["foreign_payload"] += 1
        except Stopped:
            return


async def wait_echo(client, book, ident, timeout, gate):
    deadline = min(gate.clock() + timeout, gate.started + gate.work_s + gate.drain_s)
    while book.records[ident]["status"] == "pending":
        left = deadline - gate.clock()
        if left <= 0:
            book.finish(ident, "timeout")
            return
        receive = asyncio.create_task(client.incoming.get())
        stop = asyncio.create_task(gate.stop.wait())
        try:
            done, _ = await asyncio.wait([receive, stop], timeout=left,
                                         return_when=asyncio.FIRST_COMPLETED)
            if receive in done:
                data, received_at = receive.result()
                book.receive(data, received_at)
            elif stop in done:
                book.finish(ident, "cancelled")
                raise Stopped(gate.reason or "cancelled")
            else:
                book.finish(ident, "timeout")
        finally:
            for task in (receive, stop):
                if not task.done():
                    task.cancel()
            await asyncio.gather(receive, stop, return_exceptions=True)


async def run(config, server, username, password, gate=None, client_factory=Client):
    gate = gate or Gate(config.rate, config.work_seconds)
    run_id = secrets.token_bytes(16)
    book, events, cycles, allocations = EchoBook(), [], [], []
    diagnostics = {"foreign_payload": 0, "request_duplicate": 0}
    used_ports = set()
    cycles_count, count = {"smoke": (2, 3), "stable": (1, 50),
                           "churn": (10, 5), "stop": (10, 5)}[config.profile]
    timer = None
    if config.profile == "stop":
        timer = asyncio.get_running_loop().call_later(config.cancel_after, gate.cancel, "controlled_stop")
    try:
        for cycle in range(cycles_count):
            if not gate.work_allowed():
                gate.cancel(gate.reason or "deadline")
                break
            record = {"cycle": cycle, "status": "running", "error": None,
                      "setup_ms": None, "cleanup_ms": None}
            cycles.append(record)
            pair = [client_factory(name, server, gate, username, password, "relaylab.local", events, used_ports)
                    for name in ("A", "B")]
            a, b = pair
            responder = None
            setup_start = gate.clock()
            try:
                await a.open()
                await b.open()
                if a.local[1] == b.local[1]:
                    raise ValueError("client source ports must differ")
                await a.binding()
                await b.binding()
                await a.allocate()
                await b.allocate()
                if a.relay == b.relay:
                    raise ValueError("relay transport addresses must differ")
                await a.permission(b.relay)
                await b.permission(a.relay)
                record["setup_ms"] = (gate.clock() - setup_start) * 1000
                responder = asyncio.create_task(respond(b, run_id, cycle, count, gate, diagnostics))
                for seq in range(count):
                    if not gate.work_allowed():
                        raise Stopped(gate.reason or "deadline")
                    if seq == count // 2:
                        await a.refresh()
                        await b.refresh()
                    payload = make_payload(run_id, cycle, seq, config.payload_size)

                    sent = await a.send_payload(payload)
                    ident = book.sent(payload, sent)
                    await wait_echo(a, book, ident, config.echo_timeout, gate)
                    if responder.done():
                        responder.result()

                while not a.incoming.empty():
                    payload, when = a.incoming.get_nowait()
                    book.receive(payload, when)
                current = [r for r in book.records.values() if r["cycle"] == cycle]
                record["status"] = "success" if len(current) == count and all(
                    r["status"] == "verified" for r in current) else "failed"
            except Stopped as exc:
                gate.cancel(str(exc))
                record.update(status="cancelled", error=type(exc).__name__)
            except (TimeoutError, TurnError, ValueError, OSError) as exc:
                record.update(status="failed", error=str(exc) if isinstance(exc, TurnError) else type(exc).__name__)
            finally:
                if responder:
                    responder.cancel()
                    await asyncio.gather(responder, return_exceptions=True)
                cleanup_start = gate.clock()
                cleanup_left = min(gate.cleanup_s - gate.cleanup_spent,
                                   gate.started + gate.work_s + gate.drain_s + gate.cleanup_s - gate.clock())
                if cleanup_left > 0:
                    try:
                        await asyncio.wait_for(asyncio.gather(*(c.delete() for c in pair)), cleanup_left)
                    except (TimeoutError, OSError):
                        pass
                for c in pair:
                    if c.attempted and not c.deleted:
                        c.cleanup_status = "cleanup_unconfirmed"
                gate.cleanup_spent += gate.clock() - cleanup_start
                record["cleanup_ms"] = (gate.clock() - cleanup_start) * 1000
                snapshots = [dict(c.report(), cycle=cycle) for c in pair]
                allocations.extend(snapshots)
                for c in pair:
                    c.close()
                if any(c.attempted and not c.deleted for c in pair):
                    record["status"] = "cancelled" if record["status"] == "cancelled" else "failed"
                    gate.cancel("cleanup_unconfirmed")
            if gate.stop.is_set():
                break
    finally:
        if timer:
            timer.cancel()
    elapsed = gate.clock() - gate.started
    for ident in book.records:
        book.finish(ident, "cancelled")
    rows = book.export()
    counts = {status: sum(r["status"] == status for r in rows)
              for status in ("verified", "timeout", "mismatch", "cancelled")}
    latencies = [r["latency_ms"] for r in rows if r["status"] == "verified"]


    window = gate.timeline[-1]["t_s"] + 1 / gate.rate if gate.timeline else 0
    bytes_verified = sum(r["bytes"] for r in rows if r["status"] == "verified")
    unknown = sum(a["attempted"] and not a["deleted_confirmed"] for a in allocations)
    complete = len(cycles) == cycles_count and all(c["status"] == "success" for c in cycles)
    return {
        "schema_version": 1, "version": __version__, "run_id": run_id.hex(),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "profile": config.profile, "status": "passed" if complete and not unknown else
        ("stopped" if gate.stop.is_set() else "failed"), "stop_reason": gate.reason,
        "environment": {"python": platform.python_version(), "os": platform.platform(),
                        "cpu": platform.processor() or platform.machine(), "coturn": "coturn/coturn:4.6.3",
                        "commit": config.commit, "server": list(server)},
        "configuration": {"rate_limit": gate.rate, "payload_size": config.payload_size,
                          "work_seconds": gate.work_s, "drain_seconds": gate.drain_s,
                          "cleanup_seconds": gate.cleanup_s, "echo_timeout_s": config.echo_timeout,
                          "rto_s": 0.5, "max_transaction_sends": 3},
        "cycles_started": len(cycles), "cycles_success": sum(c["status"] == "success" for c in cycles),
        "cycles_failed": sum(c["status"] == "failed" for c in cycles),
        "cycles_cancelled": sum(c["status"] == "cancelled" for c in cycles),
        "allocated_total": sum(a["allocated"] for a in allocations),
        "deleted_confirmed": sum(a["deleted_confirmed"] and a["allocated"] for a in allocations),
        "allocation_attempts": sum(a["attempted"] for a in allocations),
        "active_peak": max((sum(a["allocated"] for a in allocations if a["cycle"] == c["cycle"])
                            for c in cycles), default=0),
        "cleanup_unconfirmed": unknown, "client_reported_remaining": unknown,
        "server_remaining": None, "server_observation": "not_collected",
        "echo_sent": len(rows), **{f"echo_{k}": v for k, v in counts.items()},
        "echo_duplicate": book.duplicate, "echo_foreign": book.foreign, "echo_late": book.late,
        "payload_bytes_sent": sum(r["bytes"] for r in rows), "payload_bytes_verified": bytes_verified,
        "echo_verified_rate": counts["verified"] / len(rows) if rows else None,
        "client_sent_datagrams": len(gate.timeline), "operation_datagrams": gate.operations,
        "cleanup_datagrams": gate.cleanup_packets, "send_window_s": window,
        "actual_udp_rate": len(gate.timeline) / window if window else 0,
        "observation_s": elapsed, "verified_goodput_Bps": bytes_verified / elapsed if elapsed else 0,
        "latency_n": len(latencies), "latency_p50_ms": percentile(latencies, .50),
        "latency_p95_ms": percentile(latencies, .95), "cleanup_elapsed_s": gate.cleanup_spent,
        "cycles": cycles, "allocations": allocations, "echo_records": rows,
        "datagrams": gate.timeline, "transactions": events, "diagnostics": diagnostics,
    }
