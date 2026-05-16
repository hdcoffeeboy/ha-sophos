"""NAT rule entities for Sophos Firewall integration."""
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


def get_nat_rules(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all NAT rules from Sophos synchronously."""
    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Get>
    <NATRule></NATRule>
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
    for rule in root.findall("NATRule"):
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
            })
    return rules


class SophosNATRuleSensor(CoordinatorEntity, BinarySensorEntity):
    """Binary sensor entity representing a Sophos NAT rule."""

    def __init__(self, coordinator, rule: dict) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._rule_name      = rule["name"]
        self._attr_name      = "Status"
        self._attr_unique_id = f"sophos_nat_rule_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information for this rule."""
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator._config[CONF_HOST]}_nat_rule_{self._rule_name}")},
            name=self._rule_name,
            manufacturer="Sophos",
            model="NAT Rule",
            via_device=(DOMAIN, self.coordinator._config[CONF_HOST]),
        )

    @property
    def is_on(self) -> bool:
        """Return true if the rule is enabled."""
        for rule in self.coordinator.data.get("nat_rules", []):
            if rule["name"] == self._rule_name:
                return rule["status"] == "Enable"
        return False

    @property
    def extra_state_attributes(self) -> dict:
        """Return additional attributes."""
        for rule in self.coordinator.data.get("nat_rules", []):
            if rule["name"] == self._rule_name:
                return {
                    "description":                   rule["description"],
                    "linked_firewall_rule":          rule["linked_firewall_rule"],
                    "translated_source":             rule["translated_source"],
                    "translated_destination":        rule["translated_destination"],
                    "translated_service":            rule["translated_service"],
                    "outbound_interfaces":           rule["outbound_interfaces"],
                    "override_interface_nat_policy": rule["override_interface_nat_policy"],
                    "position":   rule.findtext("Position", ""),
                    "after_name": rule.findtext("After/Name", ""),
                }
        return {}