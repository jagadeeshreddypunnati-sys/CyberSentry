"""Version 4.0: Automated SOAR Playbook & Firewall Remediation Script Generator."""

from __future__ import annotations

from typing import Any, Dict, List


def generate_mitigation_commands(ip: str) -> Dict[str, str]:
    """Generate platform-specific firewall/WAF block commands for an IP."""
    return {
        "ip": ip,
        "linux_ufw": f"sudo ufw insert 1 deny from {ip} to any",
        "linux_iptables": f"sudo iptables -I INPUT -s {ip} -j DROP",
        "windows_powershell": (
            f'New-NetFirewallRule -DisplayName "LogGuard Block {ip}" '
            f'-Direction Inbound -RemoteAddress {ip} -Action Block'
        ),
        "nginx_waf": f"deny {ip};",
    }


def build_soar_playbook_scripts(ip_predictions: List[Dict[str, Any]], min_probability: int = 45) -> Dict[str, str]:
    """Build downloadable Linux (.sh) and Windows (.ps1) SOAR remediation scripts."""
    target_ips = [
        p["ip"] for p in ip_predictions if int(p.get("escalation_probability", 0)) >= min_probability
    ]

    sh_lines = [
        "#!/usr/bin/env bash",
        "# LogGuard SOAR Automated Remediation Playbook (Linux UFW)",
        "# Review carefully before executing in authorized environments.",
        "set -euo pipefail",
        "",
    ]
    ps1_lines = [
        "# LogGuard SOAR Automated Remediation Playbook (Windows Defender Firewall)",
        "# Run as Administrator after reviewing target IPs.",
        "",
    ]

    if not target_ips:
        sh_lines.append('echo "No IPs met the automated block threshold."')
        ps1_lines.append('Write-Host "No IPs met the automated block threshold."')
    else:
        for ip in target_ips:
            cmds = generate_mitigation_commands(ip)
            sh_lines.append(f'echo "Blocking {ip}..."')
            sh_lines.append(cmds["linux_ufw"])
            ps1_lines.append(f'Write-Host "Blocking {ip}..."')
            ps1_lines.append(cmds["windows_powershell"])

    return {
        "target_count": str(len(target_ips)),
        "bash_script": "\n".join(sh_lines) + "\n",
        "powershell_script": "\n".join(ps1_lines) + "\n",
    }
