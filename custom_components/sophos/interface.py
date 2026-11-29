"""Interface entities for Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.components.binary_sensor import BinarySensorEntity, BinarySensorDeviceClass
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST

from .api import get_entities

_LOGGER = logging.getLogger(__name__)

def get_interfaces(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all interfaces from Sophos synchronously."""
    elements = get_entities(host, username, password, port, "Interface")
    interfaces = []
    for iface in elements:
        name = iface.findtext("Name", "")
        if not name:
            continue
        interfaces.append({
            "name":               name,
            "hardware":           iface.findtext("Hardware", ""),
            "network_zone":       iface.findtext("NetworkZone", ""),
            "interface_status":   iface.findtext("InterfaceStatus", ""),
            "status":             iface.findtext("Status", ""),
            "ipv4_assignment":    iface.findtext("IPv4Assignment", ""),
            "ip_address":         iface.findtext("IPAddress", ""),
            "netmask":            iface.findtext("Netmask", ""),
            "gateway_ip":         iface.findtext("GatewayIP", ""),
            "mtu":                iface.findtext("MTU", ""),
            "interface_speed":    iface.findtext("InterfaceSpeed", ""),
        })

    return interfaces

class SophosInterfaceSensor(CoordinatorEntity, BinarySensorEntity):
    """Binary sensor entity representing a Sophos network interface."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, iface: dict) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._iface_name     = iface["name"]
        self._attr_name      = "Status"
        self._attr_unique_id = f"{self.coordinator.id_prefix}_interface_{self._iface_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information for this interface."""
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator.id_prefix}_interface_{self._iface_name}")},
            name=self._iface_name,
            manufacturer="Sophos",
            model="Interface",
            via_device=(DOMAIN, self.coordinator.id_prefix),
        )

    @property
    def is_on(self) -> bool:
        """Return true if the interface is connected."""
        for iface in self.coordinator.data.get("interfaces", []):
            if iface["name"] == self._iface_name:
                return iface["status"].startswith("Connected")
        return False

    @property
    def extra_state_attributes(self) -> dict:
        """Return additional attributes."""
        for iface in self.coordinator.data.get("interfaces", []):
            if iface["name"] == self._iface_name:
                return {
                    "hardware":        iface["hardware"],
                    "network_zone":    iface["network_zone"],
                    "interface_status": iface["interface_status"],
                    "ipv4_assignment": iface["ipv4_assignment"],
                    "ip_address":      iface["ip_address"],
                    "netmask":         iface["netmask"],
                    "gateway_ip":      iface["gateway_ip"],
                    "mtu":             iface["mtu"],
                    "interface_speed": iface["interface_speed"],
                }
        return {}