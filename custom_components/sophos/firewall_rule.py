"""Firewall rule entities for Sophos Firewall integration."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

from homeassistant.components.binary_sensor import BinarySensorEntity
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST

_LOGGER = logging.getLogger(__name__)


def get_firewall_rules(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all firewall rules from Sophos synchronously."""
    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Get>
    <FirewallRule></FirewallRule>
  </Get>
</Request>"""

    url = f"https://{host}:{port}/webconsole/APIController"
    data = urllib.parse.urlencode({"reqxml": payload}).encode("utf-8")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )

    with urllib.request.urlopen(req, context=ctx, timeout=10) as response:
        xml = response.read().decode("utf-8")

    root = ET.fromstring(xml)
    rules = []
    for rule in root.findall("FirewallRule"):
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
            })
    return rules


class SophosFirewallRuleSensor(CoordinatorEntity, BinarySensorEntity):
    """Binary sensor entity representing a Sophos firewall rule."""

    def __init__(self, coordinator, rule: dict) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._rule_name      = rule["name"]
        self._attr_name      = "Status"
        self._attr_unique_id = f"sophos_rule_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information for this rule."""
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator._config[CONF_HOST]}_rule_{self._rule_name}")},
            name=self._rule_name,
            manufacturer="Sophos",
            model="Firewall Rule",
            via_device=(DOMAIN, self.coordinator._config[CONF_HOST]),
        )

    @property
    def is_on(self) -> bool:
        """Return true if the rule is enabled."""
        for rule in self.coordinator.data.get("firewall_rules", []):
            if rule["name"] == self._rule_name:
                return rule["status"] == "Enable"
        return False

    @property
    def extra_state_attributes(self) -> dict:
        """Return additional attributes."""
        for rule in self.coordinator.data.get("firewall_rules", []):
            if rule["name"] == self._rule_name:
                return {
                    "policy_type":     rule["policy_type"],
                    "action":          rule["action"],
                    "source_zones":    rule["source_zones"],
                    "dest_zones":      rule["dest_zones"],
                    "source_networks": rule["source_networks"],
                    "dest_networks":   rule["dest_networks"],
                    "schedule":        rule["schedule"],
                    "log_traffic":     rule["log_traffic"],
                    "web_filter":      rule["web_filter"],
                    "app_control":     rule["app_control"],
                    "ips":             rule["ips"],
                    "position":   rule.findtext("Position", ""),
                    "after_name": rule.findtext("After/Name", ""),
                }
        return {}