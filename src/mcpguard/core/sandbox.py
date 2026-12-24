"""Hardened Docker sandbox wrapper for isolating untrusted stdio MCP servers."""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field

from mcpguard.core.errors import TransportError
from mcpguard.core.target import Target


@dataclass
class DockerSandboxConfig:
    """Resource and isolation limits applied when running a stdio MCP server in Docker."""

    image: str = "mcp-guard:latest"
    network: str = "none"  # none | bridge (use none for untrusted fuzzing)
    read_only_root: bool = True
    memory: str = "256m"
    cpus: str = "0.5"
    pids_limit: int = 64
    tmpfs_size: str = "32m"
    extra_args: list[str] = field(default_factory=list)


def wrap_target_in_docker(target: Target, config: DockerSandboxConfig | None = None, *, check_daemon: bool = True) -> Target:
    """Wrap a stdio Target so the target command executes inside a locked-down container.

    Security hardening flags:
    - ``--rm -i``: ephemeral container wired over stdio
    - ``--read-only`` + ``--tmpfs /tmp``: immutable root filesystem
    - ``--network=none``: zero outbound exfiltration or SSRF by default
    - ``--cap-drop=ALL`` + ``--security-opt=no-new-privileges``: no privilege escalation
    - ``--pids-limit`` / ``--memory`` / ``--cpus``: mitigates fork bombs and resource exhaustion
    """
    if target.transport != "stdio":
        raise ValueError("Docker sandbox wrapping only applies to stdio targets")
    cfg = config or DockerSandboxConfig()
    if check_daemon:
        ensure_docker_available()

    docker_cmd: list[str] = [
        "docker",
        "run",
        "--rm",
        "-i",
        f"--network={cfg.network}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--pids-limit={cfg.pids_limit}",
        f"--memory={cfg.memory}",
        f"--cpus={cfg.cpus}",
        "--user=65534:65534",
    ]
    if cfg.read_only_root:
        docker_cmd.extend(["--read-only", "--tmpfs", f"/tmp:rw,noexec,nosuid,size={cfg.tmpfs_size}"])
    for key, value in target.env.items():
        docker_cmd.extend(["-e", f"{key}={value}"])
    if target.cwd:
        docker_cmd.extend(["-v", f"{target.cwd}:/workspace:ro", "-w", "/workspace"])
    docker_cmd.extend(cfg.extra_args)
    docker_cmd.append("--entrypoint")
    docker_cmd.append(target.command[0])
    docker_cmd.append(cfg.image)
    docker_cmd.extend(target.command[1:])
    return Target(
        transport="stdio",
        command=docker_cmd,
        env={},
        cwd=None,
        init_timeout=max(target.init_timeout, 20.0),
        request_timeout=target.request_timeout,
    )


def ensure_docker_available() -> None:
    if not shutil.which("docker"):
        raise TransportError("Docker CLI not found in PATH; install Docker or omit --sandbox docker")
    probe = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=5)
    if probe.returncode != 0:
        raise TransportError(f"Docker daemon is not running: {probe.stderr.strip()[:200]}")
