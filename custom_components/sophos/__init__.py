"""The Sophos Firewall integration."""
from __future__ import annotations

import logging
from pathlib import Path

from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.util import slugify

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
    coordinator.id_prefix = entry.entry_id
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
    # SNMP also gives the appliance key, used as the entry's unique ID.
    hostname = None
    if coordinator.snmp is not None:
        info = coordinator.snmp.data["device"]
        hostname = info.get("name")
        updates = {}
        if hostname and entry.title != f"Sophos Firewall ({hostname})":
            updates["title"] = f"Sophos Firewall ({hostname})"
        app_key = info.get("app_key")
        if app_key and entry.unique_id != app_key and not any(
            e.unique_id == app_key for e in hass.config_entries.async_entries(DOMAIN)
        ):
            updates["unique_id"] = app_key
        if updates:
            hass.config_entries.async_update_entry(entry, **updates)
        if hostname:
            _async_prefix_snmp_entity_ids(hass, entry, hostname)

    device_registry = dr.async_get(hass)
    hub = device_registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.entry_id)},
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


@callback
def _async_prefix_snmp_entity_ids(hass: HomeAssistant, entry: ConfigEntry, hostname: str) -> None:
    """Give firewall-level (SNMP) entity IDs the hostname prefix.

    Only renames IDs still carrying the original "sophos_firewall_" prefix, so IDs the
    user has customised are left alone. New entities get the hostname automatically,
    because HA builds entity IDs from the device name.
    """
    ent_reg = er.async_get(hass)
    prefix = slugify(hostname)
    old = "sophos_firewall_"
    for entity in er.async_entries_for_config_entry(ent_reg, entry.entry_id):
        if not entity.unique_id.startswith(f"{entry.entry_id}_snmp_"):
            continue
        domain, object_id = entity.entity_id.split(".", 1)
        if not object_id.startswith(old):
            continue
        new_id = f"{domain}.{prefix}_{object_id[len(old):]}"
        if ent_reg.async_get(new_id) is None:
            ent_reg.async_update_entity(entity.entity_id, new_entity_id=new_id)


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Migrate old entries.

    v1 -> v2: unique IDs and device identifiers were built from the host IP
    ("sophos_rule_switch_x", "<ip>_rule_X"). They now use the config entry ID, so
    several firewalls can coexist and an IP change keeps everything. Entity IDs,
    history and dashboards are unaffected.
    """
    if entry.version > 2:
        return False  # downgrade from a newer version
    if entry.version == 1:
        host = entry.data[CONF_HOST]
        prefix = entry.entry_id

        @callback
        def _migrate_unique_id(entity: er.RegistryEntry) -> dict | None:
            if entity.unique_id.startswith("sophos_"):
                return {"new_unique_id": f"{prefix}_{entity.unique_id[len('sophos_'):]}"}
            return None

        await er.async_migrate_entries(hass, entry.entry_id, _migrate_unique_id)

        dev_reg = dr.async_get(hass)
        for device in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
            new_ids = set()
            changed = False
            for domain, value in device.identifiers:
                if domain == DOMAIN and (value == host or value.startswith(f"{host}_")):
                    new_ids.add((domain, prefix + value[len(host):]))
                    changed = True
                else:
                    new_ids.add((domain, value))
            if changed:
                dev_reg.async_update_device(device.id, new_identifiers=new_ids)

        hass.config_entries.async_update_entry(entry, version=2)
        _LOGGER.info("Migrated Sophos entry %s to version 2 (entry-based IDs)", entry.title)
    return True


async def _async_options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload the entry when options change."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)

    if unload_ok:
        hass.data[DOMAIN].pop(entry.entry_id)
        hass.services.async_remove(DOMAIN, "add_to_rule")
        hass.services.async_remove(DOMAIN, "remove_from_rule")

    return unload_ok
