"""The Sophos Firewall integration."""
from __future__ import annotations

import logging
from pathlib import Path

from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr

from .binary_sensor import SophosDataUpdateCoordinator
from .const import (
    CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_SNMP_VERSION, CONF_USERNAME,
    DEFAULT_PORT, DOMAIN, SNMP_DISABLED,
)
from .services import register_services

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[str] = ["binary_sensor", "sensor", "switch"]

DATA_STATIC_REGISTERED = "static_registered"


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

    # Optional SNMP: device info, health, licences. A failure here does not block setup;
    # the SNMP entities are simply not created until it works.
    coordinator.snmp = None
    if entry.options.get(CONF_SNMP_VERSION, SNMP_DISABLED) != SNMP_DISABLED:
        from .snmp_coordinator import SophosSnmpCoordinator

        snmp_coordinator = SophosSnmpCoordinator(hass, entry)
        await snmp_coordinator.async_refresh()
        if snmp_coordinator.last_update_success:
            coordinator.snmp = snmp_coordinator
        else:
            _LOGGER.warning(
                "SNMP is enabled but the first request failed; SNMP entities not created. "
                "Check the SNMP settings in the integration options"
            )

    store = hass.data.setdefault(DOMAIN, {})
    store[entry.entry_id] = coordinator

    # Parent firewall device, named after the firewall's hostname when SNMP provides it.
    hostname = None
    if coordinator.snmp is not None:
        hostname = coordinator.snmp.data["device"].get("name")
        title = f"Sophos Firewall ({hostname})" if hostname else entry.title
        if title != entry.title:
            hass.config_entries.async_update_entry(entry, title=title)

    device_registry = dr.async_get(hass)
    hub = device_registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, config[CONF_HOST])},
        name=hostname or "Sophos Firewall",
        manufacturer="Sophos",
        model="Firewall",
        configuration_url=f"https://{config[CONF_HOST]}:{config[CONF_PORT]}",
    )
    if coordinator.snmp is not None:
        _async_update_hub_device(hass, hub.id, coordinator.snmp)
        entry.async_on_unload(
            coordinator.snmp.async_add_listener(
                lambda: _async_update_hub_device(hass, hub.id, coordinator.snmp)
            )
        )

    # Static path for the custom card: register once per HA run (re-registering fails).
    if not store.get(DATA_STATIC_REGISTERED):
        await hass.http.async_register_static_paths([
            StaticPathConfig(
                "/sophos_static/sophos-rule-card.js",
                str(Path(__file__).parent / "www" / "sophos-rule-card.js"),
                False,
            )
        ])
        store[DATA_STATIC_REGISTERED] = True

    await register_services(hass, config, coordinator)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    entry.async_on_unload(entry.add_update_listener(_async_options_updated))
    return True


@callback
def _async_update_hub_device(hass: HomeAssistant, device_id: str, snmp_coordinator) -> None:
    """Copy model, firmware and serial from SNMP onto the hub device when they change."""
    if not snmp_coordinator.data:
        return
    info = snmp_coordinator.data["device"]
    device_registry = dr.async_get(hass)
    device = device_registry.async_get(device_id)
    if device is None:
        return
    changes = {
        "name": info.get("name") or device.name,
        "model": info.get("model") or device.model,
        "sw_version": info.get("firmware"),
        "serial_number": info.get("app_key"),
    }
    if any(getattr(device, k) != v for k, v in changes.items()):
        device_registry.async_update_device(device_id, **changes)


async def _async_options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload the entry when options change."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)

    if unload_ok:
        hass.data[DOMAIN].pop(entry.entry_id)
        hass.services.remove(DOMAIN, "add_to_rule")
        hass.services.remove(DOMAIN, "remove_from_rule")

    return unload_ok
