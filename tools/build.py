import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipapp
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def dependencies(target):
    expected = json.loads((ROOT / "vendor/hashes.json").read_text())
    for name, sha in expected.items():
        wheel = ROOT / "vendor/wheels" / name
        if hashlib.sha256(wheel.read_bytes()).hexdigest() != sha:
            raise RuntimeError(f"dependency SHA-256 mismatch: {name}")
        with zipfile.ZipFile(wheel) as archive:
            for member in archive.infolist():
                path = Path(member.filename)
                if path.is_absolute() or ".." in path.parts:
                    raise ValueError("unsafe wheel member")
            archive.extractall(target)


def build(run_tests=True):
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="relaylab-build-") as temp:
        stage = Path(temp) / "app"
        stage.mkdir()
        dependencies(stage)
        shutil.copytree(ROOT / "src/relaylab", stage / "relaylab", ignore=shutil.ignore_patterns("__pycache__"))
        if run_tests:
            import os
            env = dict(os.environ, PYTHONPATH=str(stage), PYTHONDONTWRITEBYTECODE="1")
            subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                           cwd=ROOT, env=env, check=True)
        (stage / "__main__.py").write_text("from relaylab.cli import main\nmain()\n")

        import os
        for path in stage.rglob("*"):
            os.utime(path, (1735689600, 1735689600))
        pyz = dist / "relaylab.pyz"
        zipapp.create_archive(stage, pyz, interpreter="/usr/bin/env python3", compressed=True)
    release = dist / "RelayLab-1.0.0.zip"
    with zipfile.ZipFile(release, "w", zipfile.ZIP_DEFLATED) as out:
        files = {"relaylab.pyz": pyz, "README.md": ROOT / "README.md", "LICENSE": ROOT / "LICENSE",
                 "compose.yaml": ROOT / "compose.yaml", "Dockerfile": ROOT / "Dockerfile",
                 "docker/turnserver.conf": ROOT / "docker/turnserver.conf", "tools/lab.py": ROOT / "tools/lab.py",
                 "tools/real_checks.py": ROOT / "tools/real_checks.py", ".dockerignore": ROOT / ".dockerignore"}
        for name, path in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2025, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            out.writestr(info, path.read_bytes())
    for path in (pyz, release):
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        path.with_suffix(path.suffix + ".sha256").write_text(f"{sha}  {path.name}\n")
        print(f"built {path.name}: sha256={sha}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--skip-tests", action="store_true", help="development only; CI uses mandatory tests")
    build(not p.parse_args().skip_tests)
