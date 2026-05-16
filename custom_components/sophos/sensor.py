"""Sensor platform for Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN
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

    async_add_entities(entities)