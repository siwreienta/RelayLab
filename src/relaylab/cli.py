import argparse
import asyncio
import csv
import json
import os
import re
import signal
from pathlib import Path
from . import __version__
from .runner import run
from .safety import Gate, check_target


def parser():
    p = argparse.ArgumentParser(description="RelayLab: two TURN/UDP clients in one process, isolated Docker only")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--server", default="172.30.0.2", help="pinned coturn service/IP inside supplied Compose network")
    p.add_argument("--profile", choices=["smoke", "stable", "churn", "stop"], default="churn")
    p.add_argument("--rate", type=float, default=5, help="global outgoing datagrams/s, 0 < rate <= 20, no bursts")
    p.add_argument("--payload-size", type=int, default=256, help="64..512 payload bytes, includes lab header")
    p.add_argument("--work-seconds", type=float, default=60, help="new work deadline, <=60 s")
    p.add_argument("--echo-timeout", type=float, default=2, help="echo deadline, 0 < timeout <= 5 s")
    p.add_argument("--cancel-after", type=float, default=3, help="stop-profile cancellation time, 0 < value <= 60 s")
    p.add_argument("--output", type=Path, default=Path("report.json"))
    p.add_argument("--commit", default=os.environ.get("RELAYLAB_COMMIT", "unversioned"))
    p.add_argument("--dry-run", action="store_true", help="validate config and target; send zero UDP packets")
    return p


def validate(args):
    if not 64 <= args.payload_size <= 512 or not 0 < args.echo_timeout <= 5:
        raise ValueError("payload/echo timeout outside allowed bounds")
    if not 0 < args.cancel_after <= 60:
        raise ValueError("cancel-after outside allowed bounds")
    if args.commit != "unversioned" and not re.fullmatch(r"[0-9a-f]{7,40}", args.commit):
        raise ValueError("commit must be a Git SHA")
    Gate(args.rate, args.work_seconds)
    return check_target(args.server)


async def execute(args, server, username, password):
    gate = Gate(args.rate, args.work_seconds)
    loop = asyncio.get_running_loop()
    installed = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, gate.cancel, "signal")
            installed.append(sig)
        except (NotImplementedError, RuntimeError):
            pass
    try:
        return await run(args, server, username, password, gate)
    finally:
        for sig in installed:
            loop.remove_signal_handler(sig)


def write_report(report, path):
    path.parent.mkdir(parents=True, exist_ok=True)

    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)
    fields = ["cycle", "sequence", "id", "sha256", "bytes", "status", "sent_at", "latency_ms"]
    with path.with_suffix(".csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(report["echo_records"])


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    try:
        server = validate(args)
        if args.dry_run:
            print(json.dumps({"dry_run": True, "udp_sent": 0, "server": server,
                              "clients": 2, "profile": args.profile, "rate": args.rate,
                              "payload_size": args.payload_size}))
            return
        username = os.environ.get("TURN_USERNAME", "relaylab")
        password_file = os.environ.get("TURN_PASSWORD_FILE")
        password = Path(password_file).read_text().strip() if password_file else os.environ.get("TURN_PASSWORD", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", password):
            raise ValueError("set ASCII TURN_USERNAME and TURN_PASSWORD_FILE or TURN_PASSWORD (16..128 characters)")
        report = asyncio.run(execute(args, server, username, password))
        write_report(report, args.output)
        print(f"{report['status']}: cycles={report['cycles_success']}/{report['cycles_started']}, "
              f"echo={report['echo_verified']}/{report['echo_sent']}, "
              f"cleanup_unconfirmed={report['cleanup_unconfirmed']}, "
              f"UDP={report['client_sent_datagrams']}, report={args.output}")
        if report["status"] != "passed":
            raise SystemExit(130 if report["status"] == "stopped" else 1)
    except (ValueError, OSError) as exc:
        p.error(str(exc) if isinstance(exc, ValueError) else "file/network setup failed; check local lab and paths")
