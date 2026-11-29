"""Config flow for Sophos Firewall integration."""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
from homeassistant.data_entry_flow import FlowResult
from homeassistant.exceptions import HomeAssistantError

from .api import SophosAuthError, get_entities
from .const import (
    CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_SNMP_AUTH_KEY, CONF_SNMP_AUTH_PROTOCOL,
    CONF_SNMP_COMMUNITY, CONF_SNMP_PORT, CONF_SNMP_PRIV_KEY, CONF_SNMP_PRIV_PROTOCOL,
    CONF_SNMP_USER, CONF_SNMP_VERSION, CONF_USERNAME, DEFAULT_PORT, DEFAULT_SNMP_PORT,
    DOMAIN, SNMP_DISABLED,
)

_LOGGER = logging.getLogger(__name__)

STEP_USER_DATA_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_HOST): str,
        vol.Required(CONF_USERNAME): str,
        vol.Required(CONF_PASSWORD): str,
        vol.Optional(CONF_PORT, default=DEFAULT_PORT): int,
    }
)

def _test_connection(host: str, username: str, password: str, port: int) -> bool:
    """Test connection and login to the Sophos firewall synchronously."""
    try:
        get_entities(host, username, password, port, "FirewallRule")
    except SophosAuthError as err:
        raise InvalidAuth from err
    return True


async def validate_input(hass: HomeAssistant, data: dict[str, Any]) -> dict[str, Any]:
    """Validate the user input allows us to connect."""
    try:
        await hass.async_add_executor_job(
            _test_connection,
            data[CONF_HOST],
            data[CONF_USERNAME],
            data[CONF_PASSWORD],
            data.get(CONF_PORT, DEFAULT_PORT),
        )
    except InvalidAuth:
        raise
    except Exception as err:
        raise CannotConnect from err

    return {"title": f"Sophos Firewall ({data[CONF_HOST]})"}

class ConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Sophos Firewall."""

    VERSION = 2

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: config_entries.ConfigEntry) -> SophosOptionsFlow:
        """Return the options flow."""
        return SophosOptionsFlow()

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            # Same firewall twice: refuse. (Once SNMP is set up, the entry's unique ID
            # becomes the firewall's appliance key.)
            self._async_abort_entries_match({CONF_HOST: user_input[CONF_HOST]})
            try:
                info = await validate_input(self.hass, user_input)
            except CannotConnect:
                errors["base"] = "cannot_connect"
            except InvalidAuth:
                errors["base"] = "invalid_auth"
            except Exception:
                _LOGGER.exception("Unexpected exception")
                errors["base"] = "unknown"
            else:
                return self.async_create_entry(title=info["title"], data=user_input)

        return self.async_show_form(
            step_id="user",
            data_schema=STEP_USER_DATA_SCHEMA,
            errors=errors,
        )

class CannotConnect(HomeAssistantError):
    """Error to indicate we cannot connect."""

class InvalidAuth(HomeAssistantError):
    """Error to indicate there is invalid authentication."""


def _select(options: list[str], translation_key: str) -> selector.SelectSelector:
    return selector.SelectSelector(
        selector.SelectSelectorConfig(
            options=options,
            translation_key=translation_key,
            mode=selector.SelectSelectorMode.DROPDOWN,
        )
    )


PASSWORD = selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD))


class SophosOptionsFlow(config_entries.OptionsFlow):
    """Options: SNMP connection for device info, health and licences."""

    def __init__(self) -> None:
        self._version: str = SNMP_DISABLED

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """Choose the SNMP version (or off)."""
        current = self.config_entry.options
        if user_input is not None:
            self._version = user_input[CONF_SNMP_VERSION]
            if self._version == SNMP_DISABLED:
                return self.async_create_entry(data={CONF_SNMP_VERSION: SNMP_DISABLED})
            return await (self.async_step_snmp_v3() if self._version == "v3"
                          else self.async_step_snmp_v2c())

        default = current.get(CONF_SNMP_VERSION)
        if default in (None, SNMP_DISABLED):
            default = "v3"
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema({
                vol.Required(CONF_SNMP_VERSION, default=default):
                    _select(["v3", "v2c", SNMP_DISABLED], "snmp_version"),
            }),
        )

    async def async_step_snmp_v3(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """SNMPv3 credentials."""
        current = self.config_entry.options
        errors: dict[str, str] = {}
        if user_input is not None:
            options = {CONF_SNMP_VERSION: "v3", **user_input}
            errors = await self._async_validate(options)
            if not errors:
                return self.async_create_entry(data=options)

        values = user_input or current
        schema = vol.Schema({
            vol.Required(CONF_SNMP_USER, default=values.get(CONF_SNMP_USER, "")): str,
            vol.Required(CONF_SNMP_AUTH_PROTOCOL,
                         default=values.get(CONF_SNMP_AUTH_PROTOCOL, "sha256").lower()):
                _select(["sha256", "sha512", "sha384", "sha224", "sha", "md5"], "snmp_auth"),
            vol.Required(CONF_SNMP_AUTH_KEY, default=values.get(CONF_SNMP_AUTH_KEY, "")): PASSWORD,
            vol.Required(CONF_SNMP_PRIV_PROTOCOL,
                         default=values.get(CONF_SNMP_PRIV_PROTOCOL, "aes").lower()):
                _select(["aes", "aes192", "aes256", "des"], "snmp_priv"),
            vol.Required(CONF_SNMP_PRIV_KEY, default=values.get(CONF_SNMP_PRIV_KEY, "")): PASSWORD,
            vol.Required(CONF_SNMP_PORT, default=values.get(CONF_SNMP_PORT, DEFAULT_SNMP_PORT)): int,
        })
        return self.async_show_form(step_id="snmp_v3", data_schema=schema, errors=errors)

    async def async_step_snmp_v2c(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """SNMPv2c community."""
        current = self.config_entry.options
        errors: dict[str, str] = {}
        if user_input is not None:
            options = {CONF_SNMP_VERSION: "v2c", **user_input}
            errors = await self._async_validate(options)
            if not errors:
                return self.async_create_entry(data=options)

        values = user_input or current
        schema = vol.Schema({
            vol.Required(CONF_SNMP_COMMUNITY, default=values.get(CONF_SNMP_COMMUNITY, "")): PASSWORD,
            vol.Required(CONF_SNMP_PORT, default=values.get(CONF_SNMP_PORT, DEFAULT_SNMP_PORT)): int,
        })
        return self.async_show_form(step_id="snmp_v2c", data_schema=schema, errors=errors)

    async def _async_validate(self, options: dict[str, Any]) -> dict[str, str]:
        """Try a real SNMP fetch with these settings."""
        from .snmp import SnmpError, async_fetch
        from .snmp_coordinator import async_get_engine

        try:
            engine = await async_get_engine(self.hass)
            await async_fetch(
                engine, self.config_entry.data[CONF_HOST],
                options[CONF_SNMP_PORT], options,
            )
        except SnmpError as err:
            _LOGGER.warning("SNMP test failed: %s", err)
            return {"base": "snmp_failed"}
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Unexpected SNMP error")
            return {"base": "snmp_failed"}
        return {}
