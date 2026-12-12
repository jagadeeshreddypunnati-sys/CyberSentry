"""Module 3B: Cross-log suspicious IP correlation and identification."""

from __future__ import annotations

from typing import Any, Dict, List


def identify_suspicious_ips(
    brute_force_result: Dict[str, Any],
    web_result: Dict[str, Any],
    port_scan_result: Dict[str, Any],
    all_ips: List[str],
    moderate_failed_threshold: int = 3,
) -> List[Dict[str, Any]]:
    """Aggregate suspicious indicators per IP across SSH, web, and firewall detections.

    Normal high-volume IPs that do not trigger any security rule are excluded.
    """
    bf_alerts = {a["ip"]: a for a in brute_force_result.get("alerts", [])}
    web_alerts = {a["ip"]: a for a in web_result.get("alerts", [])}
    ps_alerts = {a["ip"]: a for a in port_scan_result.get("alerts", [])}
    failed_by_ip = brute_force_result.get("failed_by_ip", {})
    suspicious_web_by_ip = web_result.get("suspicious_by_ip", {})
    ports_by_ip = port_scan_result.get("ports_by_ip", {})

    suspicious_ips: List[Dict[str, Any]] = []

    for ip in sorted(set(all_ips)):
        reasons: List[str] = []
        rules_triggered = 0

        failed_attempts = int(failed_by_ip.get(ip, 0))
        suspicious_requests = int(suspicious_web_by_ip.get(ip, 0))
        unique_ports = int(ports_by_ip.get(ip, 0))

        if ip in bf_alerts:
            rules_triggered += 1
            reasons.append(bf_alerts[ip]["reason"])
        elif failed_attempts >= moderate_failed_threshold:
            rules_triggered += 1
            reasons.append(f"Elevated failed login attempts ({failed_attempts}).")

        if ip in web_alerts:
            rules_triggered += 1
            reasons.append(web_alerts[ip]["reason"])

        if ip in ps_alerts:
            rules_triggered += 1
            reasons.append(ps_alerts[ip]["reason"])

        if rules_triggered > 0:
            suspicious_ips.append(
                {
                    "ip": ip,
                    "rules_triggered": rules_triggered,
                    "failed_attempts": failed_attempts,
                    "suspicious_requests": suspicious_requests,
                    "unique_ports": unique_ports,
                    "reasons": reasons,
                }
            )

    suspicious_ips.sort(
        key=lambda item: (item["rules_triggered"], item["failed_attempts"], item["unique_ports"]),
        reverse=True,
    )
    return suspicious_ips
