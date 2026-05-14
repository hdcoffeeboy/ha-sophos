"""Sensor platform for Sophos Firewall integration."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import timedelta

from homeassistant.components.binary_sensor import BinarySensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import (
    CoordinatorEntity,
    DataUpdateCoordinator,
    UpdateFailed,
)

from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT, DEFAULT_SCAN_INTERVAL

_LOGGER = logging.getLogger(__name__)


def _get_firewall_rules(host: str, username: str, password: str, port: int) -> list[dict]:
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
        if name and not name.startswith("#") and not name.startswith("["):
            rules.append({
                "name":        name,
                "status":      status,
                "policy_type": policy,
            })

    return rules


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Sophos sensor entities."""
    coordinator = hass.data[DOMAIN][entry.entry_id]

    async_add_entities(
        SophosFirewallRuleSensor(coordinator, rule)
        for rule in coordinator.data
    )

class SophosDataUpdateCoordinator(DataUpdateCoordinator):
    """Coordinator to fetch data from Sophos on a schedule."""

    def __init__(self, hass: HomeAssistant, config: dict) -> None:
        """Initialise the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=DEFAULT_SCAN_INTERVAL),
        )
        self._config = config

    async def _async_update_data(self) -> list[dict]:
        """Fetch data from Sophos."""
        try:
            return await self.hass.async_add_executor_job(
                _get_firewall_rules,
                self._config[CONF_HOST],
                self._config[CONF_USERNAME],
                self._config[CONF_PASSWORD],
                self._config.get(CONF_PORT, DEFAULT_PORT),
            )
        except Exception as err:
            raise UpdateFailed(f"Error communicating with Sophos: {err}") from err


class SophosFirewallRuleSensor(CoordinatorEntity, BinarySensorEntity):
    """Binary sensor entity representing a Sophos firewall rule."""

    _attr_device_class = None

    def __init__(self, coordinator: SophosDataUpdateCoordinator, rule: dict) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._rule_name = rule["name"]
        self._attr_name = "Status"
        self._attr_unique_id = f"sophos_rule_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def is_on(self) -> bool:
        """Return true if the rule is enabled."""
        for rule in self.coordinator.data:
            if rule["name"] == self._rule_name:
                return rule["status"] == "Enable"
        return False

    @property
    def extra_state_attributes(self) -> dict:
        """Return additional attributes."""
        for rule in self.coordinator.data:
            if rule["name"] == self._rule_name:
                return {"policy_type": rule["policy_type"]}
        return {}
    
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