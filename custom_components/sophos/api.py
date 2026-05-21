"""Core Sophos API functions."""
from __future__ import annotations

import logging
import ssl
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

_LOGGER = logging.getLogger(__name__)


def sophos_request(host: str, username: str, password: str, port: int, payload: str) -> ET.Element:
    """Make a request to the Sophos API and return parsed XML root."""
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

    return ET.fromstring(xml)


def get_firewall_rule_element(host: str, username: str, password: str, port: int, rule_name: str) -> ET.Element:
    """Fetch a single firewall rule and return the raw XML element."""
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

    root = sophos_request(host, username, password, port, payload)
    rule_el = root.find("FirewallRule")
    if rule_el is None:
        raise Exception(f"Firewall rule '{rule_name}' not found")
    return rule_el


def set_firewall_rule_status(
    host: str, username: str, password: str, port: int,
    rule_name: str, status: str
) -> None:
    """Set firewall rule status by fetching current state and replaying with new status."""
    rule_el = get_firewall_rule_element(host, username, password, port, rule_name)

    status_el = rule_el.find("Status")
    if status_el is not None:
        status_el.text = status
    else:
        status_el = ET.SubElement(rule_el, "Status")
        status_el.text = status

    rule_xml = ET.tostring(rule_el, encoding="unicode")

    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Set>
    {rule_xml}
  </Set>
</Request>"""

    root = sophos_request(host, username, password, port, payload)
    status_el = root.find("FirewallRule/Status")
    if status_el is not None:
        code = status_el.get("code", "")
        if code != "200":
            raise Exception(f"Sophos API error [{code}]: {status_el.text}")