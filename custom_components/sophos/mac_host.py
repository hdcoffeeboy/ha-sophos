"""MAC Host entities for Sophos Firewall integration."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

from homeassistant.components.sensor import SensorEntity
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, CONF_HOST

_LOGGER = logging.getLogger(__name__)


def get_mac_hosts(host: str, username: str, password: str, port: int) -> list[dict]:
    """Fetch all MAC hosts from Sophos synchronously."""
    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Get>
    <MACHost></MACHost>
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
    hosts = []
    for mac_host in root.findall("MACHost"):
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
        self._attr_unique_id = f"sophos_mac_host_{self._host_name.lower().replace(' ', '_')}"

    def _find_matching_device(self, hass) -> dr.DeviceEntry | None:
        """Look up existing HA device by MAC address."""
        if self._host_type != "MACAddress" or not self._mac_address:
            return None
        registry = dr.async_get(hass)
        mac_upper = self._mac_address.upper()
        _LOGGER.debug("Looking for MAC: %s", mac_upper)
        for device in registry.devices.values():
            for connection in device.connections:
                _LOGGER.debug("Device %s connection: %s", device.name, connection)
                if connection[0] == dr.CONNECTION_NETWORK_MAC:
                    if connection[1].upper() == mac_upper:
                        return device
        return None

    @property
    def device_info(self) -> DeviceInfo:
        """Return device information, merging with existing device if matched."""
        matched = self._find_matching_device(self._hass)
        if matched is not None:
            return DeviceInfo(
                identifiers=matched.identifiers,
                connections=matched.connections,
            )
        return DeviceInfo(
            identifiers={(DOMAIN, f"{self.coordinator._config[CONF_HOST]}_mac_host_{self._host_name}")},
            name=self._host_name,
            manufacturer="Sophos",
            model="MAC Host" if self._host_type == "MACAddress" else "MAC Host Group",
            via_device=(DOMAIN, self.coordinator._config[CONF_HOST]),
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