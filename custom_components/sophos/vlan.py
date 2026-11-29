"""VLAN entities for Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.components.binary_sensor import BinarySensorEntity, BinarySensorDeviceClass
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST

from .api import get_entities

_LOGGER = logging.getLogger(__name__)

def get_vlans(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all VLANs from Sophos synchronously."""
    elements = get_entities(host, username, password, port, "VLAN")
    vlans = []
    for vlan in elements:
        name = vlan.findtext("Name", "")
        if not name:
            continue
        vlans.append({
            "name":             name,
            "hardware":         vlan.findtext("Hardware", ""),
            "interface":        vlan.findtext("Interface", ""),
            "zone":             vlan.findtext("Zone", ""),
            "vlan_id":          vlan.findtext("VLANID", ""),
            "interface_status": vlan.findtext("InterfaceStatus", ""),
            "status":           vlan.findtext("Status", ""),
            "ipv4_assignment":  vlan.findtext("IPv4Assignment", ""),
            "ip_address":       vlan.findtext("IPAddress", ""),
            "netmask":          vlan.findtext("Netmask", ""),
        })

    return vlans

class SophosVLANSensor(CoordinatorEntity, BinarySensorEntity):
    """Binary sensor entity representing a Sophos VLAN interface."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    
    def __init__(self, coordinator, vlan: dict) -> None:
        """Initialise the sensor."""
        super().__init__(coordinator)
        self._vlan_name      = vlan["name"]
        self._attr_name      = "Status"
        self._attr_unique_id = f"{self.coordinator.id_prefix}_vlan_{self._vlan_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information for this VLAN."""
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator.id_prefix}_vlan_{self._vlan_name}")},
            name=self._vlan_name,
            manufacturer="Sophos",
            model="VLAN",
            via_device=(DOMAIN, self.coordinator.id_prefix),
        )

    @property
    def is_on(self) -> bool:
        """Return true if the VLAN is connected."""
        for vlan in self.coordinator.data.get("vlans", []):
            if vlan["name"] == self._vlan_name:
                return vlan["status"].startswith("Connected")
        return False

    @property
    def extra_state_attributes(self) -> dict:
        """Return additional attributes."""
        for vlan in self.coordinator.data.get("vlans", []):
            if vlan["name"] == self._vlan_name:
                return {
                    "hardware":         vlan["hardware"],
                    "interface":        vlan["interface"],
                    "zone":             vlan["zone"],
                    "vlan_id":          vlan["vlan_id"],
                    "interface_status": vlan["interface_status"],
                    "ipv4_assignment":  vlan["ipv4_assignment"],
                    "ip_address":       vlan["ip_address"],
                    "netmask":          vlan["netmask"],
                }
        return {}