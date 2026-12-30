"""Mapping of LanScope detections to MITRE ATT&CK techniques.

Reference: MITRE ATT&CK (Enterprise). Used to give each defensive alert a
recognised technique id, so findings line up with a standard taxonomy.
"""

from __future__ import annotations

# event type -> (technique id, technique name, tactic)
ATTACK_TECHNIQUES = {
    "arp_mapping_changed": ("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning", "Credential Access / Collection"),
    "arp_conflict": ("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning", "Credential Access / Collection"),
    "gateway_mac_changed": ("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning", "Credential Access / Collection"),
    "new_device": ("T1200", "Hardware Additions", "Initial Access"),
    "port_scan_observed": ("T1046", "Network Service Discovery", "Discovery"),
    "host_sweep_observed": ("T1018", "Remote System Discovery", "Discovery"),
    "rogue_dns": ("T1557", "Adversary-in-the-Middle", "Credential Access / Collection"),
    "rogue_dhcp": ("T1557.003", "Adversary-in-the-Middle: DHCP Spoofing", "Credential Access / Collection"),
    "honeypot_hit": ("T1046", "Network Service Discovery", "Discovery"),
    "weak_tls": ("T1040", "Network Sniffing (exposure)", "Credential Access"),
    "snmp_default_community": ("T1078.001", "Valid Accounts: Default Accounts", "Defense Evasion / Persistence"),
}


def enrich(event: dict) -> dict:
    """Add att&ck fields to an event dict based on its 'type'."""
    info = ATTACK_TECHNIQUES.get(event.get("type", ""))
    if info:
        tid, name, tactic = info
        event["attack"] = {"technique_id": tid, "technique": name, "tactic": tactic}
    return event


def describe(event_type: str) -> dict:
    info = ATTACK_TECHNIQUES.get(event_type)
    if not info:
        return {}
    tid, name, tactic = info
    return {"technique_id": tid, "technique": name, "tactic": tactic}
