from unittest.mock import patch, AsyncMock
from homeassistant.helpers import device_registry as dr, entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry
import custom_components.sophos.snmp as snmp

HOST = "10.9.9.1"
RULES = [{"name": "VLANs to NAS", "status": "Enable", "source_networks": ["H1"], "position": "Top", "after_name": ""}]
HOSTS = [{"name": "H1", "description": "", "type": "MACAddress", "mac_address": "AA:BB:CC:DD:EE:01", "mac_list": []}]

def snmp_data():
    raw = {"device_name": "gw-test", "model": "SFVH", "firmware": "22.0.1", "app_key": "APPKEY1",
           "uptime": 1000, "cpu_temperature": None, "memory_used_pct": 40, "memory_capacity": 100,
           "service_dns": 3, "licence_base_firewall_status": 1, "licence_base_firewall_expiry": "Dec 31 2999"}
    return snmp._shape(raw, [10, 20])

async def test_v1_to_v2(hass):
    entry = MockConfigEntry(domain="sophos", version=1, title="Sophos Firewall (10.9.9.1)",
        data={"host": HOST, "username": "u", "password": "p", "port": 4444},
        options={"snmp_version": "v2c", "snmp_community": "c", "snmp_port": 161})
    entry.add_to_hass(hass)
    dev_reg, ent_reg = dr.async_get(hass), er.async_get(hass)
    hub = dev_reg.async_get_or_create(config_entry_id=entry.entry_id, identifiers={("sophos", HOST)}, name="Sophos Firewall")
    rule_dev = dev_reg.async_get_or_create(config_entry_id=entry.entry_id, identifiers={("sophos", f"{HOST}_rule_VLANs to NAS")}, name="VLANs to NAS", via_device_id=hub.id)
    old_switch = ent_reg.async_get_or_create("switch", "sophos", "sophos_rule_switch_vlans_to_nas",
        config_entry=entry, device_id=rule_dev.id, suggested_object_id="vlans_to_nas_enabled")
    old_snmp = ent_reg.async_get_or_create("sensor", "sophos", f"{entry.entry_id}_snmp_cpu_used_pct",
        config_entry=entry, device_id=hub.id, suggested_object_id="sophos_firewall_cpu_usage")
    custom = ent_reg.async_get_or_create("sensor", "sophos", f"{entry.entry_id}_snmp_memory_used_pct",
        config_entry=entry, device_id=hub.id, suggested_object_id="my_custom_memory")

    with patch("custom_components.sophos.binary_sensor.get_firewall_rules", return_value=RULES), \
         patch("custom_components.sophos.binary_sensor.get_nat_rules", return_value=[]), \
         patch("custom_components.sophos.binary_sensor.get_interfaces", return_value=[]), \
         patch("custom_components.sophos.binary_sensor.get_vlans", return_value=[]), \
         patch("custom_components.sophos.binary_sensor.get_mac_hosts", return_value=HOSTS), \
         patch("custom_components.sophos.snmp.create_engine", return_value=object()), \
         patch("custom_components.sophos.snmp.async_fetch", AsyncMock(return_value=snmp_data())):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        assert entry.version == 2
        assert entry.unique_id == "APPKEY1"
        assert entry.title == "Sophos Firewall (gw-test)"

        sw = ent_reg.async_get(old_switch.entity_id)
        assert sw is not None, "switch entity_id must be preserved"
        assert sw.unique_id == f"{entry.entry_id}_rule_switch_vlans_to_nas"
        assert hass.states.get("switch.vlans_to_nas_enabled") is not None

        assert ent_reg.async_get("sensor.gw_test_cpu_usage") is not None, "SNMP id gets hostname prefix"
        assert ent_reg.async_get("sensor.sophos_firewall_cpu_usage") is None
        assert ent_reg.async_get("sensor.my_custom_memory") is not None, "custom id untouched"

        hub_now = dev_reg.async_get(hub.id)
        assert ("sophos", entry.entry_id) in hub_now.identifiers
        assert hub_now.name == "gw-test" and hub_now.serial_number == "APPKEY1"
        assert ("sophos", f"{entry.entry_id}_rule_VLANs to NAS") in dev_reg.async_get(rule_dev.id).identifiers

        devices = dr.async_entries_for_config_entry(dev_reg, entry.entry_id)
        hubs = [d for d in devices if ("sophos", entry.entry_id) in d.identifiers]
        assert len(hubs) == 1, "no duplicate hub device"
        assert not any(("sophos", HOST) in d.identifiers for d in devices)

        mac_dev = next(d for d in devices if d.name == "H1")
        assert (dr.CONNECTION_NETWORK_MAC, "aa:bb:cc:dd:ee:01") in mac_dev.connections

        # Reload works (static path registered once)
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()

async def test_duplicate_host_aborts(hass):
    MockConfigEntry(domain="sophos", version=2, data={"host": HOST, "username": "u", "password": "p", "port": 4444}).add_to_hass(hass)
    r = await hass.config_entries.flow.async_init("sophos", context={"source": "user"})
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {"host": HOST, "username": "u", "password": "p", "port": 4444})
    assert r["type"] == "abort" and r["reason"] == "already_configured"
