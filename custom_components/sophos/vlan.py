"""VLAN entities for Sophos Firewall integration."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

from homeassistant.components.binary_sensor import BinarySensorEntity, BinarySensorDeviceClass
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST

_LOGGER = logging.getLogger(__name__)


def get_vlans(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all VLANs from Sophos synchronously."""
    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Get>
    <VLAN></VLAN>
  </Get>
</Request>"""

    url = f"https://{host}:{port}/webconsole/APIController"
    data = urllib.parse.urlencode({"reqxml": payload}).encode("utf-8")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )

    with urllib.request.urlopen(req, context=ctx, timeout=10) as response:
        xml = response.read().decode("utf-8")

    root = ET.fromstring(xml)
    vlans = []
    for vlan in root.findall("VLAN"):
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
        self._attr_unique_id = f"sophos_vlan_{self._vlan_name.lower().replace(' ', '_')}"

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information for this VLAN."""
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator._config[CONF_HOST]}_vlan_{self._vlan_name}")},
            name=self._vlan_name,
            manufacturer="Sophos",
            model="VLAN",
            via_device=(DOMAIN, self.coordinator._config[CONF_HOST]),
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