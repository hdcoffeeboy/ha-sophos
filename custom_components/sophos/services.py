"""Services for Sophos Firewall integration."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.exceptions import ServiceValidationError
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT

_LOGGER = logging.getLogger(__name__)

SERVICE_ADD_TO_RULE = "add_to_rule"
SERVICE_REMOVE_FROM_RULE = "remove_from_rule"


def _get_rule(host: str, username: str, password: str, port: int, rule_name: str) -> dict:
    """Fetch a single firewall rule synchronously."""
    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Get>
    <FirewallRule>
      <Filter>
        <key name="Name" criteria="=">{rule_name}</key>
      </Filter>
    </FirewallRule>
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
    rule_el = root.find("FirewallRule")
    if rule_el is None:
        raise HomeAssistantError(f"Firewall rule '{rule_name}' not found")

    return {
        "name":            rule_el.findtext("Name", ""),
        "policy_type":     rule_el.findtext("PolicyType", "Network"),
        "position":        rule_el.findtext("Position", ""),
        "after_name":      rule_el.findtext("After/Name", ""),
        "source_networks": [
            n.text for n in rule_el.findall("NetworkPolicy/SourceNetworks/Network") if n.text
        ],
    }


def _set_source_networks(
    host: str, username: str, password: str, port: int,
    rule_name: str, policy_type: str, position: str,
    after_name: str, networks: list[str]
) -> None:
    """Set source networks on a firewall rule synchronously."""
    network_xml = "\n".join(f"        <Network>{n}</Network>" for n in networks)

    if position == "After" and after_name:
        position_xml = f"""  <Position>After</Position>
  <After>
    <Name>{after_name}</Name>
  </After>"""
    else:
        position_xml = f"  <Position>{position}</Position>"

    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Set>
    <FirewallRule>
      <Name>{rule_name}</Name>
      <PolicyType>{policy_type}</PolicyType>
{position_xml}
      <NetworkPolicy>
        <SourceNetworks>
{network_xml}
        </SourceNetworks>
      </NetworkPolicy>
    </FirewallRule>
  </Set>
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
    status_el = root.find("FirewallRule/Status")
    if status_el is not None:
        code = status_el.get("code", "")
        if code != "200":
            raise HomeAssistantError(f"Sophos API error [{code}]: {status_el.text}")


async def _handle_add_to_rule(hass: HomeAssistant, call: ServiceCall, config: dict) -> None:
    """Handle the add_to_rule service call."""
    rule_name    = call.data["rule_name"]
    network_name = call.data["network_name"]

    rule = await hass.async_add_executor_job(
        _get_rule,
        config[CONF_HOST],
        config[CONF_USERNAME],
        config[CONF_PASSWORD],
        config.get(CONF_PORT, DEFAULT_PORT),
        rule_name,
    )

    if network_name in rule["source_networks"]:
        _LOGGER.info("'%s' is already in source networks of '%s'", network_name, rule_name)
        return

    updated = rule["source_networks"] + [network_name]

    await hass.async_add_executor_job(
        _set_source_networks,
        config[CONF_HOST],
        config[CONF_USERNAME],
        config[CONF_PASSWORD],
        config.get(CONF_PORT, DEFAULT_PORT),
        rule_name,
        rule["policy_type"],
        rule["position"],
        rule["after_name"],
        updated,
    )
    _LOGGER.info("Added '%s' to source networks of '%s'", network_name, rule_name)


async def _handle_remove_from_rule(hass: HomeAssistant, call: ServiceCall, config: dict) -> None:
    """Handle the remove_from_rule service call."""
    rule_name    = call.data["rule_name"]
    network_name = call.data["network_name"]

    rule = await hass.async_add_executor_job(
        _get_rule,
        config[CONF_HOST],
        config[CONF_USERNAME],
        config[CONF_PASSWORD],
        config.get(CONF_PORT, DEFAULT_PORT),
        rule_name,
    )

    if network_name not in rule["source_networks"]:
        _LOGGER.info("'%s' is not in source networks of '%s'", network_name, rule_name)
        return

    updated = [n for n in rule["source_networks"] if n != network_name]

    await hass.async_add_executor_job(
        _set_source_networks,
        config[CONF_HOST],
        config[CONF_USERNAME],
        config[CONF_PASSWORD],
        config.get(CONF_PORT, DEFAULT_PORT),
        rule_name,
        rule["policy_type"],
        rule["position"],
        rule["after_name"],
        updated,
    )
    _LOGGER.info("Removed '%s' from source networks of '%s'", network_name, rule_name)


async def register_services(hass: HomeAssistant, config: dict, coordinator) -> None:
    """Register Sophos services."""

    async def handle_add_to_rule(call: ServiceCall) -> None:
        await _handle_add_to_rule(hass, call, config)
        await coordinator.async_request_refresh()

    async def handle_remove_from_rule(call: ServiceCall) -> None:
        await _handle_remove_from_rule(hass, call, config)
        await coordinator.async_request_refresh()

    hass.services.async_register(
        DOMAIN,
        SERVICE_ADD_TO_RULE,
        handle_add_to_rule,
    )

    hass.services.async_register(
        DOMAIN,
        SERVICE_REMOVE_FROM_RULE,
        handle_remove_from_rule,
    )