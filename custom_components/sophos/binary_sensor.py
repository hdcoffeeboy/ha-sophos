"""Binary sensor platform for Sophos Firewall integration."""
from __future__ import annotations

import logging
from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import (
    DataUpdateCoordinator,
    UpdateFailed,
)

from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT, DEFAULT_SCAN_INTERVAL
from .firewall_rule import get_firewall_rules
from .nat_rule import get_nat_rules
from .mac_host import get_mac_hosts
from .interface import get_interfaces, SophosInterfaceSensor
from .vlan import get_vlans, SophosVLANSensor

_LOGGER = logging.getLogger(__name__)

class SophosDataUpdateCoordinator(DataUpdateCoordinator):
    """Coordinator to fetch all data from Sophos on a schedule."""

    def __init__(self, hass, config: dict) -> None:
        """Initialise the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=DEFAULT_SCAN_INTERVAL),
        )
        self._config = config
        # Prefix for unique IDs and device identifiers: the config entry ID.
        self.id_prefix: str | None = None
        self.snmp = None

    def async_patch_item(self, key: str, name: str, **fields) -> None:
        """Update one item in the cached data and notify entities immediately.

        Used after a confirmed write, so the UI does not wait for a full poll.
        """
        if not self.data:
            return
        data = dict(self.data)
        data[key] = [
            {**item, **fields} if item.get("name") == name else item
            for item in data.get(key, [])
        ]
        self.async_set_updated_data(data)

    async def _async_update_data(self) -> dict:
        """Fetch all data from Sophos."""
        try:
            firewall_rules = await self.hass.async_add_executor_job(
                get_firewall_rules,
                self._config[CONF_HOST],
                self._config[CONF_USERNAME],
                self._config[CONF_PASSWORD],
                self._config.get(CONF_PORT, DEFAULT_PORT),
            )
            nat_rules = await self.hass.async_add_executor_job(
                get_nat_rules,
                self._config[CONF_HOST],
                self._config[CONF_USERNAME],
                self._config[CONF_PASSWORD],
                self._config.get(CONF_PORT, DEFAULT_PORT),
            )
            interfaces = await self.hass.async_add_executor_job(
                get_interfaces,
                self._config[CONF_HOST],
                self._config[CONF_USERNAME],
                self._config[CONF_PASSWORD],
                self._config.get(CONF_PORT, DEFAULT_PORT),
            )
            vlans = await self.hass.async_add_executor_job(
                get_vlans,
                self._config[CONF_HOST],
                self._config[CONF_USERNAME],
                self._config[CONF_PASSWORD],
                self._config.get(CONF_PORT, DEFAULT_PORT),
            )
            mac_hosts = await self.hass.async_add_executor_job(
                get_mac_hosts,
                self._config[CONF_HOST],
                self._config[CONF_USERNAME],
                self._config[CONF_PASSWORD],
                self._config.get(CONF_PORT, DEFAULT_PORT),
            )
            return {
                "firewall_rules": firewall_rules,
                "nat_rules":      nat_rules,
                "interfaces":     interfaces,
                "vlans":          vlans,
                "mac_hosts":      mac_hosts,
            }
        except Exception as err:
            raise UpdateFailed(f"Error communicating with Sophos: {err}") from err

async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Sophos binary sensor entities."""
    coordinator = hass.data[DOMAIN][entry.entry_id]

    entities = []

    entities.extend(
        SophosInterfaceSensor(coordinator, iface)
        for iface in coordinator.data["interfaces"]
    )
    entities.extend(
        SophosVLANSensor(coordinator, vlan)
        for vlan in coordinator.data["vlans"]
    )

    if getattr(coordinator, "snmp", None) is not None:
        from .system import build_binary_sensors
        entities.extend(build_binary_sensors(coordinator.snmp))

    async_add_entities(entities)