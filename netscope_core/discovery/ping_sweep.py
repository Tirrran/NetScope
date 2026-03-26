from __future__ import annotations

from typing import List, Optional, Tuple
import concurrent.futures
import re
import time

from netscope_core.adapters.os_commands import build_ping_cmd
from netscope_core.adapters.subprocess_runner import run_command

TIME_RE = re.compile(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)


def ping_once(ip: str, timeout_sec: float, count: int = 1) -> Tuple[bool, Optional[float]]:
    cmd = build_ping_cmd(ip, count=count, timeout_sec=timeout_sec)
    start = time.time()
    rc, out, _ = run_command(cmd, timeout_sec=timeout_sec + 1.0)
    elapsed = (time.time() - start) * 1000.0
    if rc != 0:
        return False, None
    match = TIME_RE.search(out)
    if match:
        return True, float(match.group(1))
    return True, round(elapsed, 2)


def ping_sweep(
    ips: List[str],
    timeout_sec: float,
    concurrency: int = 128,
    count: int = 1,
) -> List[str]:
    alive: List[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        future_map = {
            executor.submit(ping_once, ip, timeout_sec, count): ip for ip in ips
        }
        for future in concurrent.futures.as_completed(future_map):
            ip = future_map[future]
            try:
                ok, _ = future.result()
            except Exception:
                ok = False
            if ok:
                alive.append(ip)
    return alive
