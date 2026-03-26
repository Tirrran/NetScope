from __future__ import annotations

from typing import Dict, Iterable, List

from netscope_core.models import PortInfo, RiskFlag

DEFAULT_RISK_PORTS: Dict[int, str] = {
    21: "FTP exposed",
    23: "Telnet exposed",
    139: "NetBIOS exposed",
    445: "SMB exposed",
    3389: "RDP exposed",
}


def assess_risks(
    open_ports: Iterable[PortInfo], risk_ports: Iterable[int] | None = None
) -> List[RiskFlag]:
    risk_set = set(risk_ports) if risk_ports is not None else set(DEFAULT_RISK_PORTS)
    risks: List[RiskFlag] = []
    for port in open_ports:
        if port.port in risk_set:
            label = DEFAULT_RISK_PORTS.get(port.port, "Risky port")
            risks.append(RiskFlag(port=port.port, label=label))
            port.risk = True
    return risks


def infer_roles(open_ports: Iterable[PortInfo]) -> List[str]:
    roles: List[str] = []
    port_set = {p.port for p in open_ports}
    if 22 in port_set:
        roles.append("ssh")
    if 80 in port_set or 443 in port_set or 8080 in port_set:
        roles.append("web")
    if 445 in port_set or 139 in port_set:
        roles.append("smb")
    if 3389 in port_set:
        roles.append("rdp")
    if 9100 in port_set or 515 in port_set:
        roles.append("printer")
    if 53 in port_set:
        roles.append("dns")
    if 25 in port_set:
        roles.append("mail")
    if 3306 in port_set:
        roles.append("db:mysql")
    if 5432 in port_set:
        roles.append("db:postgres")
    if 6379 in port_set:
        roles.append("db:redis")
    if 7000 in port_set or 7001 in port_set:
        roles.append("media")
    if 62078 in port_set:
        roles.append("mobile")
    if 161 in port_set or 162 in port_set or 8291 in port_set or 10001 in port_set:
        roles.append("network-mgmt")
    return roles
