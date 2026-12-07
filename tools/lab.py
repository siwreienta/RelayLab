import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def command(*args, capture=False, check=True):
    result = subprocess.run(["docker", "compose", *args], cwd=ROOT, check=check,
                            text=True, capture_output=capture)
    return result


def prepare():
    if not shutil.which("docker"):
        raise SystemExit("Docker with Compose v2 is required. Start Docker Desktop, then rerun this command.")
    command("version")
    if not (ROOT / "relaylab.pyz").exists() and not (ROOT / "dist/relaylab.pyz").exists():
        subprocess.run([sys.executable, "tools/build.py"], cwd=ROOT, check=True)
    secret_dir = ROOT / ".secrets"
    secret_dir.mkdir(exist_ok=True, mode=0o700)
    password_file = secret_dir / "turn_password.txt"
    if not password_file.exists():
        password_file.write_text(secrets.token_hex(24) + "\n")
        password_file.chmod(0o600)
    password = password_file.read_text().strip()
    import re
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", password):
        raise SystemExit("Invalid local secret format")
    runtime = ROOT / ".runtime"
    runtime.mkdir(exist_ok=True, mode=0o700)
    config = runtime / "turnserver.conf"
    config.write_text((ROOT / "docker/turnserver.conf").read_text() + f"\nuser=relaylab:{password}\n")

    config.chmod(0o644)
    reports = ROOT / "reports"
    reports.mkdir(exist_ok=True)
    command("build", "cli")
    command("up", "-d", "coturn")

    for _ in range(20):
        container = command("ps", "--all", "--quiet", "coturn", capture=True).stdout.strip()
        if container:
            state = subprocess.run(["docker", "inspect", "--format", "{{.State.Running}}", container],
                                   text=True, capture_output=True, check=True).stdout.strip()
            if state != "true":
                logs()
                raise RuntimeError("coturn exited during startup; see reports/coturn.log")
        log_text = command("logs", "--no-color", "coturn", capture=True).stdout
        if "Total General servers" in log_text or "Total auth threads" in log_text:
            break
        time.sleep(.5)
    info = subprocess.run(["docker", "image", "inspect", "coturn/coturn:4.6.3",
                           "--format", "{{json .RepoDigests}}"], text=True, capture_output=True, check=True)
    (reports / "coturn-image.json").write_text(info.stdout)


def check_report(path, profile):
    r = json.loads(path.read_text())
    assert r["echo_sent"] == sum(r["echo_" + k] for k in ("verified", "timeout", "mismatch", "cancelled"))
    assert r["client_sent_datagrams"] <= 1000 and r["operation_datagrams"] <= 900
    assert r["cleanup_datagrams"] <= 100 and r["active_peak"] <= 5
    assert r["cleanup_elapsed_s"] <= 10.1 and r["observation_s"] <= 110.1
    times = [d["t_s"] for d in r["datagrams"]]
    gap = 1 / r["configuration"]["rate_limit"]
    assert all(b - a >= gap - 1e-5 for a, b in zip(times, times[1:])), "rate burst"
    ports = [a["source_port"] for a in r["allocations"] if a["source_port"] is not None]
    assert len(ports) == len(set(ports)), "reused client source port"
    assert all(a["relay"] is None or a["relay"][0] == "172.30.0.2" for a in r["allocations"])
    assert r["cleanup_unconfirmed"] == 0, "cleanup requires investigation"
    if profile == "stop":
        assert r["status"] == "stopped" and r["stop_reason"] == "controlled_stop"
        assert r["cycles_cancelled"] >= 1
    else:
        cycles, echoes = {"smoke": (2, 6), "stable": (1, 50), "churn": (10, 50)}[profile]
        assert r["status"] == "passed" and r["cycles_success"] == cycles
        assert r["echo_verified"] == echoes and r["echo_mismatch"] == r["echo_timeout"] == 0
        assert r["allocated_total"] == r["deleted_confirmed"] == cycles * 2
        assert all(a["refreshes"] >= 1 for a in r["allocations"])


def profile(name, output=None):
    filename = output or f"{name}.json"
    result = command("run", "--rm", "cli", "--profile", name, "--output", "/reports/" + filename,
                     capture=True, check=False)
    (ROOT / "reports" / filename.replace(".json", ".log")).write_text(result.stdout + result.stderr)
    print(result.stdout, end="")
    if result.returncode not in ((0, 130) if name == "stop" else (0,)):
        raise RuntimeError(f"CLI failed ({result.returncode}); see reports/{filename.replace('.json', '.log')}")
    check_report(ROOT / "reports" / filename, name)


def logs():
    result = command("logs", "--no-color", "coturn", capture=True, check=False)
    (ROOT / "reports/coturn.log").write_text(result.stdout + result.stderr)


def main():
    p = argparse.ArgumentParser(description='One-command isolated Docker launcher for source checkout AND release ZIP.')
    p.add_argument("action", choices=["up", "smoke", "stable", "churn", "stop", "negative", "experiments", "down", "logs"])
    args = p.parse_args()
    if args.action == "down":
        command("down", "--remove-orphans")
        return
    if args.action == "logs":
        logs()
        return
    prepare()
    if args.action == "up":
        return
    try:
        if args.action == "negative":
            command("run", "--rm", "--entrypoint", "python", "cli", "/app/real_checks.py")
        elif args.action == "experiments":
            for name in ("stable", "churn"):
                for repeat in range(1, 4):

                    profile("smoke", f"warmup-{name}-{repeat}.json")
                    profile(name, f"{name}-{repeat}.json")
            profile("smoke", "warmup-stop.json")
            profile("stop", "stop-1.json")
        else:
            profile(args.action)
    finally:
        logs()


if __name__ == "__main__":
    main()
