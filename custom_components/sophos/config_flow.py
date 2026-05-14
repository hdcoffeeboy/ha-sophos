"""Config flow for Sophos Firewall integration."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResult
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN, CONF_HOST, CONF_USERNAME, CONF_PASSWORD, CONF_PORT, DEFAULT_PORT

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
    """Test connection to Sophos firewall synchronously."""
    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Get>
    <FirewallRule></FirewallRule>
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
    login_status = root.findtext("Login/status", "")
    if "Successful" not in login_status:
        raise InvalidAuth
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

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}

        if user_input is not None:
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
    