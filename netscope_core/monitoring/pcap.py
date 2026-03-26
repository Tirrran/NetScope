from __future__ import annotations

from typing import Optional, Tuple, List

from netscope_core.adapters.os_commands import build_tcpdump_cmd, build_tshark_cmd, find_executable
from netscope_core.adapters.subprocess_runner import run_command


def capture_packets(
    interface: str,
    count: int = 10,
    bpf_filter: Optional[str] = None,
    duration_sec: float = 0.0,
    timeout_sec: Optional[float] = None,
    fields_mode: bool = False,
    fields: Optional[List[str]] = None,
) -> Tuple[Optional[str], str]:
    effective_timeout = timeout_sec
    if effective_timeout is None:
        # Keep capture responsive in UI and avoid long hangs on quiet links.
        effective_timeout = max(6.0, duration_sec + 2.0)
    effective_timeout = max(1.0, float(effective_timeout))

    if find_executable("tcpdump"):
        cmd = build_tcpdump_cmd(interface, count=count)
        if bpf_filter:
            cmd.append(bpf_filter)
        rc, out, _ = run_command(cmd, timeout_sec=effective_timeout)
        if rc in (0, 124) and out:
            return out, "tcpdump"
        return None, "tcpdump"
    if find_executable("tshark"):
        if fields_mode or fields:
            use_fields = fields or ["frame.len", "_ws.col.Protocol"]
            cmd = ["tshark", "-i", interface, "-c", str(count), "-T", "fields"]
            for field in use_fields:
                cmd.extend(["-e", field])
        else:
            cmd = build_tshark_cmd(interface, count=count)
        if bpf_filter:
            cmd.extend(["-f", bpf_filter])
        if duration_sec > 0:
            cmd.extend(["-a", f"duration:{int(duration_sec)}"])
        rc, out, _ = run_command(cmd, timeout_sec=effective_timeout)
        if rc in (0, 124) and out:
            return out, "tshark"
        return None, "tshark"
    return None, ""
