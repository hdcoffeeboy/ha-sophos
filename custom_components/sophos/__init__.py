"""The Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.components.http import StaticPathConfig

from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT
from .binary_sensor import SophosDataUpdateCoordinator
from .services import register_services
from pathlib import Path

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[str] = ["binary_sensor", "sensor", "switch"]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Sophos Firewall from a config entry."""
    config = {
        CONF_HOST:     entry.data[CONF_HOST],
        CONF_USERNAME: entry.data[CONF_USERNAME],
        CONF_PASSWORD: entry.data[CONF_PASSWORD],
        CONF_PORT:     entry.data.get(CONF_PORT, DEFAULT_PORT),
    }

    coordinator = SophosDataUpdateCoordinator(hass, config)
    await coordinator.async_config_entry_first_refresh()

    hass.data.setdefault(DOMAIN, {})
    hass.data[DOMAIN][entry.entry_id] = coordinator

    # Register the parent firewall device
    device_registry = dr.async_get(hass)
    device_registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, config[CONF_HOST])},
        name="Sophos Firewall",
        manufacturer="Sophos",
        model="Firewall",
    )

    # Register static path for custom card
    await hass.http.async_register_static_paths([
        StaticPathConfig(
            "/sophos_static/sophos-rule-card.js",
            str(Path(__file__).parent / "www" / "sophos-rule-card.js"),
            False,
        )
    ])

    # Register services
    await register_services(hass, config, coordinator)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    return True

async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)

    if unload_ok:
        hass.data[DOMAIN].pop(entry.entry_id)
        hass.services.remove(DOMAIN, "add_to_rule")
        hass.services.remove(DOMAIN, "remove_from_rule")

    return unload_ok

def __init__(self, coordinator, rule: dict) -> None:
    """Initialise the sensor."""
    _LOGGER.debug("Creating FirewallRuleMembershipSensor for rule: %s", rule)
    super().__init__(coordinator)
    self._rule_name      = rule.get("name", "unknown")
    self._attr_name      = "MAC Host Members"
    self._attr_unique_id = f"sophos_rule_mac_members_{self._rule_name.lower().replace(' ', '_')}"
    _LOGGER.debug("Created FirewallRuleMembershipSensor: %s", self._rule_name)