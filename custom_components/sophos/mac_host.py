"""MAC Host entities for Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.components.sensor import SensorEntity
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST

from .api import get_entities

_LOGGER = logging.getLogger(__name__)

def get_mac_hosts(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all MAC hosts from Sophos synchronously."""
    elements = get_entities(host, username, password, port, "MACHost")
    hosts = []
    for mac_host in elements:
        name        = mac_host.findtext("Name", "")
        description = mac_host.findtext("Description", "")
        host_type   = mac_host.findtext("Type", "")

        if not name:
            continue

        if host_type == "MACAddress":
            hosts.append({
                "name":        name,
                "description": description,
                "type":        host_type,
                "mac_address": mac_host.findtext("MACAddress", ""),
                "mac_list":    [],
            })
        elif host_type == "MACLIST":
            mac_list = [
                m.text for m in mac_host.findall("MACList/MACAddress") if m.text
            ]
            hosts.append({
                "name":        name,
                "description": description,
                "type":        host_type,
                "mac_address": "",
                "mac_list":    mac_list,
            })

    return hosts

def mac_host_device_info(coordinator, host_name: str, host_type: str, mac_address: str) -> DeviceInfo:
    """Device info for a MAC host, shared by every entity on that device.

    Always named, so HA never falls back to the config entry title.
    Single-MAC hosts carry the MAC as a connection, so HA shows them as
    linked to devices from other integrations (UniFi, Shelly, ...) with the
    same MAC. HA keeps those as separate, linked devices; it does not rename them.
    """
    host = coordinator.id_prefix
    info = DeviceInfo(
        identifiers={(DOMAIN, f"{host}_mac_host_{host_name}")},
        name=host_name,
        manufacturer="Sophos",
        model="MAC Host" if host_type == "MACAddress" else "MAC Host Group",
        via_device=(DOMAIN, host),
    )
    if host_type == "MACAddress" and mac_address:
        info["connections"] = {(dr.CONNECTION_NETWORK_MAC, dr.format_mac(mac_address))}
    return info

class SophosMACHostSensor(CoordinatorEntity, SensorEntity):
    """Sensor entity representing a Sophos MAC host."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, mac_host: dict, hass) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._host_name      = mac_host["name"]
        self._host_type      = mac_host["type"]
        self._mac_address    = mac_host["mac_address"]
        self._hass           = hass
        self._attr_name      = "MAC Host"
        self._attr_unique_id = f"{self.coordinator.id_prefix}_mac_host_{self._host_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information for this MAC host."""
        return mac_host_device_info(
            self.coordinator, self._host_name, self._host_type, self._mac_address
        )

    @property
    def native_value(self) -> str:
        """Return the MAC address or list count as the state."""
        for host in self.coordinator.data.get("mac_hosts", []):
            if host["name"] == self._host_name:
                if host["type"] == "MACAddress":
                    return host["mac_address"]
                else:
                    return f"{len(host['mac_list'])} addresses"
        return "unknown"

    @property
    def extra_state_attributes(self) -> dict:
        """Return additional attributes."""
        for host in self.coordinator.data.get("mac_hosts", []):
            if host["name"] == self._host_name:
                attrs = {
                    "sophos_name": host["name"],
                    "description": host["description"],
                    "type":        host["type"],
                }
                if host["type"] == "MACAddress":
                    attrs["mac_address"] = host["mac_address"]
                else:
                    attrs["mac_addresses"] = host["mac_list"]
                return attrs
        return {}