from __future__ import annotations

from typing import List, Tuple
import subprocess


def run_command(cmd: List[str], timeout_sec: float = 5.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return 124, exc.stdout or "", exc.stderr or "timeout"
    return proc.returncode, proc.stdout or "", proc.stderr or ""
