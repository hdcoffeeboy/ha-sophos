"""Sensor platform for Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.components.sensor import SensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST
from .mac_host import SophosMACHostSensor

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Sophos sensor entities."""
    coordinator = hass.data[DOMAIN][entry.entry_id]

    entities = []

    entities.extend(
        SophosMACHostSensor(coordinator, host, hass)
        for host in coordinator.data["mac_hosts"]
    )

    # MAC host rule membership sensors
    entities.extend(
        SophosMACHostRuleMembershipSensor(coordinator, host, hass)
        for host in coordinator.data["mac_hosts"]
        if host["type"] == "MACAddress"
    )

    # Firewall rule MAC host membership sensors
    _LOGGER.debug(
        "Firewall rules for membership sensors: %s",
        [r.get("name") for r in coordinator.data["firewall_rules"]]
    )

    entities.extend(
        SophosFirewallRuleMembershipSensor(coordinator, rule)
        for rule in coordinator.data["firewall_rules"]
        if rule.get("name")
    )

    for i, entity in enumerate(entities):
        if entity is None:
            _LOGGER.error("Entity at index %d is None", i)
        else:
            _LOGGER.debug("Entity %d: %s", i, entity._attr_unique_id)

    async_add_entities(entities)


class SophosMACHostRuleMembershipSensor(CoordinatorEntity, SensorEntity):
    """Sensor showing which firewall rules a MAC host is a member of."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, mac_host: dict, hass) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._host_name      = mac_host["name"]
        self._mac_address    = mac_host["mac_address"]
        self._hass           = hass
        self._attr_name      = "Firewall Rule Membership"
        self._attr_unique_id = f"sophos_mac_host_membership_{self._host_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information — attach to same device as MAC host sensor."""
        from homeassistant.helpers import device_registry as dr
        registry = dr.async_get(self._hass)
        mac_upper = self._mac_address.upper()
        for device in registry.devices.values():
            for connection in device.connections:
                if connection[0] == dr.CONNECTION_NETWORK_MAC:
                    if connection[1].upper() == mac_upper:
                        return DeviceInfo(
                            connections={(dr.CONNECTION_NETWORK_MAC, self._mac_address.lower())},
                        )
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator._config[CONF_HOST]}_mac_host_{self._host_name}")},
        )

    @property
    def native_value(self) -> str:
        """Return count of rules this host is a member of."""
        rules = self._get_member_rules()
        count = len(rules)
        return f"{count} rule{'s' if count != 1 else ''}"

    @property
    def extra_state_attributes(self) -> dict:
        """Return list of rules this host is a member of."""
        return {
            "rules":       self._get_member_rules(),
            "sophos_name": self._host_name,
        }

    def _get_member_rules(self) -> list[str]:
        """Find all firewall rules that include this MAC host in source networks."""
        member_rules = []
        for rule in self.coordinator.data.get("firewall_rules", []):
            if self._host_name in rule.get("source_networks", []):
                member_rules.append(rule["name"])
        return member_rules


class SophosFirewallRuleMembershipSensor(CoordinatorEntity, SensorEntity):
    """Sensor showing which MAC hosts are in a firewall rule's source networks."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, rule: dict) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._rule_name      = rule["name"]
        self._attr_name      = "MAC Host Members"
        self._attr_unique_id = f"sophos_rule_mac_members_{self._rule_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information — attach to firewall rule device."""
        _LOGGER.debug(
            "FirewallRuleMembership device_info: host=%s rule=%s",
            self.coordinator._config.get(CONF_HOST),
            self._rule_name,
        )
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator._config[CONF_HOST]}_rule_{self._rule_name}")},
            name=self._rule_name,
            manufacturer="Sophos",
            model="Firewall Rule",
            via_device=(DOMAIN, self.coordinator._config[CONF_HOST]),
        )
    
    @property
    def native_value(self) -> str:
        """Return count of MAC host members."""
        members = self._get_mac_host_members()
        count = len(members)
        return f"{count} member{'s' if count != 1 else ''}"

    @property
    def extra_state_attributes(self) -> dict:
        """Return list of MAC hosts in this rule's source networks."""
        return {
            "mac_host_members": self._get_mac_host_members(),
            "all_source_networks": self._get_all_source_networks(),
        }

    def _get_mac_host_members(self) -> list[str]:
        """Find MAC hosts that are in this rule's source networks."""
        mac_host_names = {
            host["name"] for host in self.coordinator.data.get("mac_hosts", [])
        }
        members = []
        for rule in self.coordinator.data.get("firewall_rules", []):
            if rule["name"] == self._rule_name:
                for network in rule.get("source_networks", []):
                    if network in mac_host_names:
                        members.append(network)
        return members

    def _get_all_source_networks(self) -> list[str]:
        """Return all source networks for this rule."""
        for rule in self.coordinator.data.get("firewall_rules", []):
            if rule["name"] == self._rule_name:
                return rule.get("source_networks", [])
        return []