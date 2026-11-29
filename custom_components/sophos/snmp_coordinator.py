"""Coordinator polling the firewall over SNMP for device info, health and licences."""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import CONF_HOST, CONF_SNMP_PORT, DEFAULT_SNMP_PORT, DEFAULT_SNMP_SCAN_INTERVAL, DOMAIN

_LOGGER = logging.getLogger(__name__)

DATA_SNMP_ENGINE = "snmp_engine"


async def async_get_engine(hass: HomeAssistant):
    """Return the shared SNMP engine, creating it in the executor on first use."""
    from .snmp import create_engine  # pysnmp is only imported when SNMP is enabled

    store = hass.data.setdefault(DOMAIN, {})
    if DATA_SNMP_ENGINE not in store:
        store[DATA_SNMP_ENGINE] = await hass.async_add_executor_job(create_engine)
    return store[DATA_SNMP_ENGINE]


class SophosSnmpCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Fetch SNMP data on a schedule."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_snmp",
            update_interval=timedelta(seconds=DEFAULT_SNMP_SCAN_INTERVAL),
        )
        self.entry = entry
        self._host = entry.data[CONF_HOST]
        self._port = entry.options.get(CONF_SNMP_PORT, DEFAULT_SNMP_PORT)

    async def _async_update_data(self) -> dict[str, Any]:
        from .snmp import SnmpError, async_fetch

        engine = await async_get_engine(self.hass)
        try:
            return await async_fetch(engine, self._host, self._port, dict(self.entry.options))
        except SnmpError as err:
            raise UpdateFailed(f"SNMP error: {err}") from err
        except Exception as err:  # pysnmp raises a variety of errors on network failure
            raise UpdateFailed(f"SNMP request failed: {err}") from err
