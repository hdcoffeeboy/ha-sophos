"""NAT rule data for Sophos Firewall integration."""
from __future__ import annotations

import logging

from .api import get_entities

_LOGGER = logging.getLogger(__name__)

def get_nat_rules(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all NAT rules from Sophos synchronously."""
    elements = get_entities(host, username, password, port, "NATRule")
    rules = []
    for rule in elements:
        name   = rule.findtext("Name", "")
        status = rule.findtext("Status", "")

        outbound_interfaces = [i.text for i in rule.findall("OutboundInterfaces/Interface")]

        if name and not name.startswith("#") and not name.startswith("["):
            rules.append({
                "name":                        name,
                "status":                      status,
                "description":                 rule.findtext("Description", ""),
                "linked_firewall_rule":        rule.findtext("LinkedFirewallrule", ""),
                "translated_source":           rule.findtext("TranslatedSource", ""),
                "translated_destination":      rule.findtext("TranslatedDestination", ""),
                "translated_service":          rule.findtext("TranslatedService", ""),
                "outbound_interfaces":         outbound_interfaces,
                "override_interface_nat_policy": rule.findtext("OverrideInterfaceNATPolicy", ""),
                "position":        rule.findtext("Position", ""),
                "after_name":      rule.findtext("After/Name", ""),
            })
    return rules
