"""Sophos Firewall XML API client.

All requests are built with ElementTree, so names and credentials are escaped.

Writes follow one pattern (update_entity):
  1. Get the full element from the firewall.
  2. Change only the intended field.
  3. Refuse to write if the element has no <Position> (the rule could move).
  4. Set the full element back.
  5. Get it again and check that position and the intended change stuck.
"""
from __future__ import annotations

import logging
import socket
import ssl
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Callable

from homeassistant.exceptions import HomeAssistantError

_LOGGER = logging.getLogger(__name__)

READ_TIMEOUT = 30    # Gets can be slow while the firewall is applying a change.
WRITE_TIMEOUT = 60   # Sets reply only after the change is applied.
VERIFY_ATTEMPTS = 6  # Re-reads after a timed-out Set.
VERIFY_DELAY = 5     # Seconds between those re-reads.

class SophosError(HomeAssistantError):
    """Error returned by, or while talking to, the Sophos API."""

class SophosAuthError(SophosError):
    """Login rejected by the firewall."""

def _is_timeout(err: Exception) -> bool:
    """True for a socket timeout, raw or wrapped in a URLError."""
    reason = getattr(err, "reason", None)
    return isinstance(err, (socket.timeout, TimeoutError)) or isinstance(
        reason, (socket.timeout, TimeoutError)
    )

# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------

def build_request(username: str, password: str, operation: str, *items: ET.Element) -> str:
    """Return a full <Request> XML string with escaped login and the given items."""
    request = ET.Element("Request")
    login = ET.SubElement(request, "Login")
    ET.SubElement(login, "Username").text = username
    ET.SubElement(login, "Password").text = password
    op = ET.SubElement(request, operation)
    for item in items:
        op.append(item)
    return ET.tostring(request, encoding="unicode")

def sophos_request(host: str, port: int, payload: str, timeout: int = READ_TIMEOUT) -> ET.Element:
    """POST a request to the firewall and return the parsed <Response> root."""
    url = f"https://{host}:{port}/webconsole/APIController"
    data = urllib.parse.urlencode({"reqxml": payload}).encode("utf-8")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as response:
        root = ET.fromstring(response.read().decode("utf-8"))

    # Request-level error, e.g. API disabled or caller IP not allowed.
    top_status = root.find("Status")
    if top_status is not None and top_status.get("code", "200") != "200":
        raise SophosError(f"Sophos API error [{top_status.get('code')}]: {top_status.text}")

    login_status = root.findtext("Login/status")
    if login_status is not None and "Successful" not in login_status:
        raise SophosAuthError(f"Sophos login failed: {login_status}")

    return root

# --------------------------------------------------------------------------
# Get / Set
# --------------------------------------------------------------------------

def get_entities(host: str, username: str, password: str, port: int, tag: str) -> list[ET.Element]:
    """Return every element of one entity type (e.g. 'FirewallRule')."""
    payload = build_request(username, password, "Get", ET.Element(tag))
    root = sophos_request(host, port, payload)
    # An empty result comes back as one element holding only a <Status>.
    return [el for el in root.findall(tag) if el.find("Name") is not None]

def get_entity(host: str, username: str, password: str, port: int, tag: str, name: str) -> ET.Element:
    """Return one element by exact name. Raises SophosError if not found."""
    item = ET.Element(tag)
    filt = ET.SubElement(item, "Filter")
    key = ET.SubElement(filt, "key", {"name": "Name", "criteria": "="})
    key.text = name

    root = sophos_request(host, port, build_request(username, password, "Get", item))
    for el in root.findall(tag):
        if el.findtext("Name") == name:
            return el
    raise SophosError(f"{tag} '{name}' not found on the firewall")

def set_entity(host: str, username: str, password: str, port: int, element: ET.Element) -> None:
    """Send a full element as a Set and check the response code."""
    root = sophos_request(
        host, port, build_request(username, password, "Set", element), timeout=WRITE_TIMEOUT
    )
    status = root.find(f"{element.tag}/Status")
    if status is None:
        raise SophosError(f"No status returned for {element.tag} Set")
    if status.get("code", "") != "200":
        raise SophosError(f"Sophos API error [{status.get('code')}]: {status.text}")

# --------------------------------------------------------------------------
# Safe read-modify-write
# --------------------------------------------------------------------------

def _position(el: ET.Element) -> tuple[str | None, str | None]:
    """Return (Position, After/Name) for a rule element."""
    return el.findtext("Position"), el.findtext("After/Name")

def _leaves(el: ET.Element) -> Counter:
    """Flatten an element into a multiset of (path, text) leaves, ignoring order."""
    out: Counter = Counter()

    def walk(node: ET.Element, path: str) -> None:
        children = list(node)
        if not children:
            out[(path, (node.text or "").strip())] += 1
        for child in children:
            walk(child, f"{path}/{child.tag}")

    walk(el, el.tag)
    return out

def update_entity(
    host: str, username: str, password: str, port: int,
    tag: str, name: str,
    mutate: Callable[[ET.Element], None],
) -> ET.Element:
    """Fetch an element, apply `mutate` to it, write it back in full, then verify.

    Returns the element as read back from the firewall after the write.
    """
    element = get_entity(host, username, password, port, tag, name)
    original_position = _position(element)
    original = _leaves(element)

    if original_position[0] is None:
        raise SophosError(
            f"{tag} '{name}' has no <Position> in the API response; "
            "refusing to write because the rule could move"
        )

    mutate(element)

    if _position(element) != original_position:
        raise SophosError("Internal error: change would alter rule position; not sent")

    expected = _leaves(element)
    # Leaves the change is meant to add or remove, with their intended counts.
    intended = {k: expected[k] for k in (expected - original) + (original - expected)}

    try:
        set_entity(host, username, password, port, element)
        timed_out = False
    except (OSError, socket.timeout) as err:
        if not _is_timeout(err):
            raise
        # The firewall often applies the change but replies too late. Confirm by reading back.
        _LOGGER.info("%s '%s' Set timed out; checking whether it was applied", tag, name)
        timed_out = True

    def applied(el: ET.Element) -> bool:
        leaves = _leaves(el)
        return all(leaves[k] == v for k, v in intended.items())

    after = _read_back(host, username, password, port, tag, name,
                       until=applied if timed_out else None)
    actual = _leaves(after)

    if timed_out and not applied(after):
        raise SophosError(
            f"Write to {tag} '{name}' timed out and the change is not visible on the "
            "firewall. Check the firewall before retrying."
        )

    if _position(after) != original_position:
        raise SophosError(
            f"{tag} '{name}' position changed from {original_position} to "
            f"{_position(after)} after write. Check rule order on the firewall."
        )

    if expected != actual:
        _LOGGER.warning(
            "%s '%s' differs from what was sent. Missing: %s. Unexpected: %s",
            tag, name,
            sorted((expected - actual).elements()),
            sorted((actual - expected).elements()),
        )
    return after

def _read_back(
    host: str, username: str, password: str, port: int,
    tag: str, name: str, until: Callable[[ET.Element], bool] | None,
) -> ET.Element:
    """Get an element after a write.

    With `until`, keep re-reading (tolerating timeouts) until it returns True
    or the attempts run out; the last element read is returned either way.
    """
    if until is None:
        return get_entity(host, username, password, port, tag, name)

    last: ET.Element | None = None
    for attempt in range(1, VERIFY_ATTEMPTS + 1):
        try:
            last = get_entity(host, username, password, port, tag, name)
            if until(last):
                return last
        except (OSError, socket.timeout) as err:
            if not _is_timeout(err):
                raise
        if attempt < VERIFY_ATTEMPTS:
            time.sleep(VERIFY_DELAY)
    if last is None:
        raise SophosError(f"Could not read {tag} '{name}' back after a timed-out write")
    return last

def set_rule_status(
    host: str, username: str, password: str, port: int,
    tag: str, name: str, status: str,
) -> str:
    """Enable or disable a FirewallRule or NATRule. `status` is 'Enable' or 'Disable'."""
    def mutate(el: ET.Element) -> None:
        status_el = el.find("Status")
        if status_el is None:
            raise SophosError(f"{tag} '{name}' has no <Status> element; not changed")
        status_el.text = status

    after = update_entity(host, username, password, port, tag, name, mutate)
    return after.findtext("Status", "")

def _policy(rule: ET.Element) -> ET.Element:
    """Return the NetworkPolicy or UserPolicy element of a firewall rule."""
    for tag in ("NetworkPolicy", "UserPolicy"):
        policy = rule.find(tag)
        if policy is not None:
            return policy
    raise SophosError("Firewall rule has no NetworkPolicy or UserPolicy")

def source_networks(rule: ET.Element) -> list[str]:
    """Source network names of a firewall rule; ["Any"] when none are set."""
    return [
        n.text for n in rule.findall(f"{_policy(rule).tag}/SourceNetworks/Network") if n.text
    ] or ["Any"]


def modify_firewall_rule_source_networks(
    host: str, username: str, password: str, port: int,
    rule_name: str, add: str | None = None, remove: str | None = None,
) -> list[str] | None:
    """Add or remove one network object on a firewall rule's source networks.

    Returns the rule's source networks as read back after the write,
    or None if nothing needed to change.
    Refuses changes that would alter the rule's meaning:
      - adding to a rule whose source is "Any" (would narrow it to one host)
      - removing the last source network (would widen it to "Any")
    """
    element = get_entity(host, username, password, port, "FirewallRule", rule_name)
    networks = element.find(f"{_policy(element).tag}/SourceNetworks")
    current = [] if networks is None else [n.text for n in networks.findall("Network") if n.text]

    if add is not None and add in current:
        return None
    if remove is not None and remove not in current:
        return None
    if add is not None and networks is None:
        raise SophosError(
            f"Source networks of '{rule_name}' are 'Any'. Adding '{add}' would "
            "restrict the rule to that host only; not changed"
        )
    if remove is not None and len(current) == 1:
        raise SophosError(
            f"'{remove}' is the last source network of '{rule_name}'. Removing it "
            "would open the rule to 'Any'; not changed"
        )

    def mutate(el: ET.Element) -> None:
        nets = el.find(f"{_policy(el).tag}/SourceNetworks")
        if add is not None:
            ET.SubElement(nets, "Network").text = add
        if remove is not None:
            for n in nets.findall("Network"):
                if n.text == remove:
                    nets.remove(n)

    after = update_entity(host, username, password, port, "FirewallRule", rule_name, mutate)
    return source_networks(after)
