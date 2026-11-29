"""Switch platform for Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT
from .api import set_rule_status

_LOGGER = logging.getLogger(__name__)

DATA_KEYS = {"FirewallRule": "firewall_rules", "NATRule": "nat_rules"}


async def _async_set_rule_status(entity: CoordinatorEntity, tag: str, rule_name: str, status: str) -> None:
    """Enable/disable a rule, then show the confirmed state straight away."""
    config = entity.coordinator._config
    confirmed = await entity.hass.async_add_executor_job(
        set_rule_status,
        config[CONF_HOST],
        config[CONF_USERNAME],
        config[CONF_PASSWORD],
        config.get(CONF_PORT, DEFAULT_PORT),
        tag,
        rule_name,
        status,
    )
    entity.coordinator.async_patch_item(DATA_KEYS[tag], rule_name, status=confirmed)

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
        self._attr_unique_id = f"{self.coordinator.id_prefix}_rule_switch_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information."""
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator.id_prefix}_rule_{self._rule_name}")},
            name=self._rule_name,
            manufacturer="Sophos",
            model="Firewall Rule",
            via_device=(DOMAIN, self.coordinator.id_prefix),
        )

    @property
    def available(self) -> bool:
        """Unavailable (not off) when the rule is missing from the last poll."""
        return super().available and any(
            r["name"] == self._rule_name for r in self.coordinator.data.get("firewall_rules", [])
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
        """Set the rule status."""
        await _async_set_rule_status(self, "FirewallRule", self._rule_name, status)

class SophosNATRuleSwitch(CoordinatorEntity, SwitchEntity):
    """Switch entity representing a Sophos NAT rule."""

    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator, rule: dict) -> None:
        """Initialise the switch."""
        super().__init__(coordinator)
        self._rule_name      = rule["name"]
        self._attr_name      = "Enabled"
        self._attr_unique_id = f"{self.coordinator.id_prefix}_nat_rule_switch_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information."""
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator.id_prefix}_nat_rule_{self._rule_name}")},
            name=self._rule_name,
            manufacturer="Sophos",
            model="NAT Rule",
            via_device=(DOMAIN, self.coordinator.id_prefix),
        )

    @property
    def available(self) -> bool:
        """Unavailable (not off) when the rule is missing from the last poll."""
        return super().available and any(
            r["name"] == self._rule_name for r in self.coordinator.data.get("nat_rules", [])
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
        """Set the rule status."""
        await _async_set_rule_status(self, "NATRule", self._rule_name, status)
