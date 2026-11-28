"""Firewall rule data for Sophos Firewall integration."""
from __future__ import annotations

import logging

from .api import get_entities

_LOGGER = logging.getLogger(__name__)

def get_firewall_rules(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all firewall rules from Sophos synchronously."""
    elements = get_entities(host, username, password, port, "FirewallRule")
    rules = []
    for rule in elements:
        name   = rule.findtext("Name", "")
        status = rule.findtext("Status", "")
        policy = rule.findtext("PolicyType", "")

        # Zones
        source_zones = [z.text for z in rule.findall("NetworkPolicy/SourceZones/Zone")] or ["Any"]
        dest_zones   = [z.text for z in rule.findall("NetworkPolicy/DestinationZones/Zone")] or ["Any"]

        # Networks
        source_networks = [n.text for n in rule.findall("NetworkPolicy/SourceNetworks/Network") if n.text] or ["Any"]
        dest_networks   = [n.text for n in rule.findall("NetworkPolicy/DestinationNetworks/Network") if n.text] or ["Any"]

        # Policy settings
        action     = rule.findtext("NetworkPolicy/Action", "") or rule.findtext("UserPolicy/Action", "")
        schedule   = rule.findtext("NetworkPolicy/Schedule", "") or rule.findtext("UserPolicy/Schedule", "")
        log        = rule.findtext("NetworkPolicy/LogTraffic", "") or rule.findtext("UserPolicy/LogTraffic", "")
        web_filter = rule.findtext("NetworkPolicy/WebFilter", "") or rule.findtext("UserPolicy/WebFilter", "")
        app_control = rule.findtext("NetworkPolicy/ApplicationControl", "") or rule.findtext("UserPolicy/ApplicationControl", "")
        ips        = rule.findtext("NetworkPolicy/IntrusionPrevention", "") or rule.findtext("UserPolicy/IntrusionPrevention", "")

        if name and not name.startswith("#") and not name.startswith("["):
            rules.append({
                "name":            name,
                "status":          status,
                "policy_type":     policy,
                "action":          action,
                "source_zones":    source_zones,
                "dest_zones":      dest_zones,
                "source_networks": source_networks,
                "dest_networks":   dest_networks,
                "schedule":        schedule,
                "log_traffic":     log,
                "web_filter":      web_filter,
                "app_control":     app_control,
                "ips":             ips,
                "position":        rule.findtext("Position", ""),
                "after_name":      rule.findtext("After/Name", ""),
            })
    return rules
