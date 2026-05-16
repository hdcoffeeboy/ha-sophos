"""Switch platform for Sophos Firewall integration."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT

_LOGGER = logging.getLogger(__name__)


def _set_rule_status(
    host: str, username: str, password: str, port: int,
    rule_name: str, rule_type: str, policy_type: str,
    status: str, position: str, after_name: str
) -> None:
    """Set a firewall or NAT rule status synchronously."""
    if position == "After" and after_name:
        position_xml = f"""  <Position>After</Position>
  <After>
    <Name>{after_name}</Name>
  </After>"""
    else:
        position_xml = f"  <Position>{position}</Position>"

    policy_type_xml = f"\n      <PolicyType>{policy_type}</PolicyType>" if rule_type == "FirewallRule" else ""

    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Set>
    <{rule_type}>
      <Name>{rule_name}</Name>{policy_type_xml}
{position_xml}
      <Status>{status}</Status>
    </{rule_type}>
  </Set>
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
    status_el = root.find(f"{rule_type}/Status")
    if status_el is not None:
        code = status_el.get("code", "")
        if code != "200":
            raise Exception(f"Sophos API error [{code}]: {status_el.text}")


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Sophos switch entities."""
    coordinator = hass.data[DOMAIN][entry.entry_id]

    entities = []

    entities.extend(
        SophosFirewallRuleSwitch(coordinator, rule)
        for rule in coordinator.data["firewall_rules"]
    )
    entities.extend(
        SophosNATRuleSwitch(coordinator, rule)
        for rule in coordinator.data["nat_rules"]
    )

    async_add_entities(entities)


class SophosFirewallRuleSwitch(CoordinatorEntity, SwitchEntity):
    """Switch entity representing a Sophos firewall rule."""

    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator, rule: dict) -> None:
        """Initialise the switch."""
        super().__init__(coordinator)
        self._rule_name      = rule["name"]
        self._attr_name      = "Enabled"
        self._attr_unique_id = f"sophos_rule_switch_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information."""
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

    async def async_turn_on(self, **kwargs) -> None:
        """Enable the firewall rule."""
        await self._set_status("Enable")

    async def async_turn_off(self, **kwargs) -> None:
        """Disable the firewall rule."""
        await self._set_status("Disable")

    async def _set_status(self, status: str) -> None:
        """Set the rule status, preserving position."""
        rule_data = next(
            (r for r in self.coordinator.data.get("firewall_rules", [])
             if r["name"] == self._rule_name), None
        )
        if rule_data is None:
            return

        await self.hass.async_add_executor_job(
            _set_rule_status,
            self.coordinator._config[CONF_HOST],
            self.coordinator._config[CONF_USERNAME],
            self.coordinator._config[CONF_PASSWORD],
            self.coordinator._config.get(CONF_PORT, DEFAULT_PORT),
            self._rule_name,
            "FirewallRule",
            rule_data.get("policy_type", "Network"),
            status,
            rule_data.get("position", ""),
            rule_data.get("after_name", ""),
        )
        await self.coordinator.async_request_refresh()


class SophosNATRuleSwitch(CoordinatorEntity, SwitchEntity):
    """Switch entity representing a Sophos NAT rule."""

    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator, rule: dict) -> None:
        """Initialise the switch."""
        super().__init__(coordinator)
        self._rule_name      = rule["name"]
        self._attr_name      = "Enabled"
        self._attr_unique_id = f"sophos_nat_rule_switch_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information."""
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

    async def async_turn_on(self, **kwargs) -> None:
        """Enable the NAT rule."""
        await self._set_status("Enable")

    async def async_turn_off(self, **kwargs) -> None:
        """Disable the NAT rule."""
        await self._set_status("Disable")

    async def _set_status(self, status: str) -> None:
        """Set the rule status, preserving position."""
        rule_data = next(
            (r for r in self.coordinator.data.get("nat_rules", [])
             if r["name"] == self._rule_name), None
        )
        if rule_data is None:
            return

        await self.hass.async_add_executor_job(
            _set_rule_status,
            self.coordinator._config[CONF_HOST],
            self.coordinator._config[CONF_USERNAME],
            self.coordinator._config[CONF_PASSWORD],
            self.coordinator._config.get(CONF_PORT, DEFAULT_PORT),
            self._rule_name,
            "NATRule",
            "",
            status,
            rule_data.get("position", ""),
            rule_data.get("after_name", ""),
        )
        await self.coordinator.async_request_refresh()