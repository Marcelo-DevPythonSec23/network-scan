"""Metadados do ambiente e capacidades disponíveis. O indisponível vira ``None``."""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import os
import platform
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _run(*command: str) -> str | None:
    try:
        return subprocess.run(command, cwd=REPO, capture_output=True, text=True, check=True,
                              timeout=30).stdout.rstrip("\n")
    except (OSError, subprocess.SubprocessError):
        return None


def _read(path: str, key: str | None = None) -> str | None:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return None
    if key is None:
        return text.strip()
    for line in text.splitlines():
        if line.startswith(key):
            return line.split(":", 1)[1].strip()
    return None


def _kib(key: str) -> int | None:
    value = _read("/proc/meminfo", key)
    return int(value.split()[0]) * 1024 if value else None


def capabilities() -> set[str]:
    found = set()
    for name, module in (("numpy", "numpy"), ("sklearn", "sklearn")):
        if importlib.util.find_spec(module):
            found.add(name)
    if _run("unshare", "-Urn", "true") is not None and shutil.which("ip"):
        found.add("userns")
    if os.geteuid() != 0:
        found.add("non_root")
    from traffic import native_fast
    from traffic.libpcap_backend import is_available
    if is_available():
        found.add("libpcap")
    if native_fast.batch_available():
        found.add("native")
    return found


def dependencies() -> dict[str, str]:
    return {dist.metadata["Name"]: dist.version for dist in importlib.metadata.distributions()
            if dist.metadata["Name"]}


def framework_sha256() -> str:
    """Hash do código que mede: o framework e o construtor de pacotes dos testes."""
    files = sorted((REPO / "experiments").glob("*.py")) + sorted((REPO / "experiments" / "cases").glob("*.py"))
    digest = hashlib.sha256()
    for path in [*files, REPO / "tests" / "tools" / "packets.py"]:
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


def snapshot() -> dict:
    """Campos estáveis ao longo da campanha."""
    status = _run("git", "status", "--porcelain")
    diff = _run("git", "diff", "HEAD")
    toml = _read(str(REPO / "pyproject.toml")) or ""
    version = next((line.split("=")[1].strip().strip('"') for line in toml.splitlines()
                    if line.startswith("version")), None)
    return {
        "git_commit": _run("git", "rev-parse", "HEAD"),
        "git_branch": _run("git", "branch", "--show-current"),
        "git_dirty_files": None if status is None else status.splitlines(),
        "git_diff_sha256": None if diff is None else hashlib.sha256(diff.encode()).hexdigest(),
        "nexus_version": version,
        "framework_sha256": framework_sha256(),
        "dependencies": dependencies(),
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()} {platform.machine()}",
        "cpu_model": _read("/proc/cpuinfo", "model name"),
        "cpu_count": os.cpu_count(),
        "ram_bytes": _kib("MemTotal"),
    }


def momentary() -> dict:
    """Campos que mudam a cada execução."""
    return {
        "cpu_governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "ram_available_bytes": _kib("MemAvailable"),
        "disk_free_bytes": shutil.disk_usage(REPO).free,
        "load_average": list(os.getloadavg()),
    }
