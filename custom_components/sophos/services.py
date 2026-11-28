"""Services for Sophos Firewall integration."""
from __future__ import annotations

import logging

from homeassistant.core import HomeAssistant, ServiceCall

from .api import modify_firewall_rule_source_networks
from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT

_LOGGER = logging.getLogger(__name__)

SERVICE_ADD_TO_RULE = "add_to_rule"
SERVICE_REMOVE_FROM_RULE = "remove_from_rule"

async def register_services(hass: HomeAssistant, config: dict, coordinator) -> None:
    """Register Sophos services."""

    async def _modify(call: ServiceCall, add: bool) -> None:
        rule_name    = call.data["rule_name"]
        network_name = call.data["network_name"]

        networks = await hass.async_add_executor_job(
            lambda: modify_firewall_rule_source_networks(
                config[CONF_HOST],
                config[CONF_USERNAME],
                config[CONF_PASSWORD],
                config.get(CONF_PORT, DEFAULT_PORT),
                rule_name,
                add=network_name if add else None,
                remove=None if add else network_name,
            )
        )
        if networks is not None:
            coordinator.async_patch_item(
                "firewall_rules", rule_name, source_networks=networks
            )
            _LOGGER.info(
                "%s '%s' %s source networks of '%s'",
                "Added" if add else "Removed", network_name,
                "to" if add else "from", rule_name,
            )
        else:
            _LOGGER.info(
                "'%s' already %s source networks of '%s'; nothing to do",
                network_name, "in" if add else "absent from", rule_name,
            )

    async def handle_add_to_rule(call: ServiceCall) -> None:
        await _modify(call, add=True)

    async def handle_remove_from_rule(call: ServiceCall) -> None:
        await _modify(call, add=False)

    hass.services.async_register(DOMAIN, SERVICE_ADD_TO_RULE, handle_add_to_rule)
    hass.services.async_register(DOMAIN, SERVICE_REMOVE_FROM_RULE, handle_remove_from_rule)
