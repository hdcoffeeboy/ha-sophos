"""SNMP client for Sophos Firewall device information, health and licences.

Uses SFOS-FIREWALL-MIB (enterprise 2604) plus HOST-RESOURCES-MIB for CPU load.
Read-only. Supports SNMPv3 (preferred) and v2c.
"""
from __future__ import annotations

import logging
from datetime import date, datetime
from typing import Any

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    get_cmd,
    walk_cmd,
)
import pysnmp.hlapi.v3arch.asyncio as hlapi

_LOGGER = logging.getLogger(__name__)

SNMP_TIMEOUT = 5
SNMP_RETRIES = 1

# Option values (case-insensitive) -> pysnmp protocol names.
AUTH_PROTOCOLS = {
    "SHA256": "usmHMAC192SHA256AuthProtocol",
    "SHA512": "usmHMAC384SHA512AuthProtocol",
    "SHA384": "usmHMAC256SHA384AuthProtocol",
    "SHA224": "usmHMAC128SHA224AuthProtocol",
    "SHA": "usmHMACSHAAuthProtocol",
    "MD5": "usmHMACMD5AuthProtocol",
}
PRIV_PROTOCOLS = {
    "AES": "usmAesCfb128Protocol",
    "AES192": "usmAesCfb192Protocol",
    "AES256": "usmAesCfb256Protocol",
    "DES": "usmDESPrivProtocol",
}

SFOS = "1.3.6.1.4.1.2604.5.1"
HR_PROCESSOR_LOAD = "1.3.6.1.2.1.25.3.3.1.2"

# Scalars fetched in one GET: key -> OID.
SCALARS: dict[str, str] = {
    "device_name":     f"{SFOS}.1.1.0",
    "model":           f"{SFOS}.1.2.0",
    "firmware":        f"{SFOS}.1.3.0",
    "app_key":         f"{SFOS}.1.4.0",
    "ips_version":     f"{SFOS}.1.6.0",
    "uptime":          f"{SFOS}.2.2.0",
    "disk_capacity":   f"{SFOS}.2.4.1.0",
    "disk_used_pct":   f"{SFOS}.2.4.2.0",
    "memory_capacity": f"{SFOS}.2.5.1.0",
    "memory_used_pct": f"{SFOS}.2.5.2.0",
    "swap_capacity":   f"{SFOS}.2.5.3.0",
    "swap_used_pct":   f"{SFOS}.2.5.4.0",
    "live_users":      f"{SFOS}.2.6.0",
    "ha_enabled":      f"{SFOS}.4.1.0",
    "cpu_temperature": f"{SFOS}.9.2.0",
}

SERVICES = [
    "pop3", "imap4", "smtp", "ftp", "http", "antivirus", "antispam", "dns", "ha",
    "ips", "apache", "ntp", "tomcat", "ssl_vpn", "ipsec_vpn", "database", "network",
    "garner", "drouting", "sshd", "dgd",
]
SERVICE_STATES = {
    0: "untouched", 1: "stopped", 2: "initializing", 3: "running",
    4: "exiting", 5: "dead", 6: "frozen", 7: "unregistered",
}
SERVICE_PROBLEM_STATES = {"dead", "frozen"}

LICENCES = [
    ("base_firewall",         "Base Firewall"),
    ("network_protection",    "Network Protection"),
    ("web_protection",        "Web Protection"),
    ("email_protection",      "Email Protection"),
    ("web_server_protection", "Web Server Protection"),
    ("sandstorm",             "Sandstorm"),
    ("enhanced_support",      "Enhanced Support"),
    ("enhanced_plus_support", "Enhanced Plus Support"),
    ("central_orchestration", "Central Orchestration"),
]
LICENCE_STATES = {
    0: "none", 1: "evaluating", 2: "not_subscribed", 3: "subscribed",
    4: "expired", 5: "deactivated",
}

for _i, _name in enumerate(SERVICES, start=1):
    SCALARS[f"service_{_name}"] = f"{SFOS}.3.{_i}.0"
for _i, (_key, _label) in enumerate(LICENCES, start=1):
    SCALARS[f"licence_{_key}_status"] = f"{SFOS}.5.{_i}.1.0"
    SCALARS[f"licence_{_key}_expiry"] = f"{SFOS}.5.{_i}.2.0"


class SnmpError(Exception):
    """SNMP request failed."""


def create_engine() -> SnmpEngine:
    """Create an SNMP engine. Blocking (loads MIBs): run in the executor."""
    return SnmpEngine()


def build_auth(options: dict[str, Any]) -> CommunityData | UsmUserData:
    """Build pysnmp auth data from the integration options."""
    if options.get("snmp_version") == "v2c":
        return CommunityData(options["snmp_community"], mpModel=1)
    return UsmUserData(
        options["snmp_user"],
        authKey=options["snmp_auth_key"],
        privKey=options["snmp_priv_key"],
        authProtocol=getattr(hlapi, AUTH_PROTOCOLS[options["snmp_auth_protocol"].upper()]),
        privProtocol=getattr(hlapi, PRIV_PROTOCOLS[options["snmp_priv_protocol"].upper()]),
    )


def _value(raw: Any) -> Any:
    """Convert a pysnmp value to a plain Python value, or None if absent."""
    cls = type(raw).__name__
    if cls in ("NoSuchObject", "NoSuchInstance", "EndOfMibView", "Null"):
        return None
    if cls in ("OctetString", "DisplayString"):
        return str(raw)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return str(raw)


def parse_expiry(text: str | None) -> date | None:
    """Parse a licence expiry like 'Dec 31 2999'. Returns None if not a date."""
    if not text:
        return None
    try:
        return datetime.strptime(text.strip(), "%b %d %Y").date()
    except ValueError:
        return None


async def async_fetch(
    engine: SnmpEngine, host: str, port: int, options: dict[str, Any]
) -> dict[str, Any]:
    """Fetch all device data. Raises SnmpError on failure."""
    auth = build_auth(options)
    target = await UdpTransportTarget.create(
        (host, port), timeout=SNMP_TIMEOUT, retries=SNMP_RETRIES
    )

    raw: dict[str, Any] = {}
    keys = list(SCALARS)
    # Several smaller GETs keep each response well under typical UDP limits.
    for start in range(0, len(keys), 20):
        chunk = keys[start:start + 20]
        err_ind, err_status, err_index, var_binds = await get_cmd(
            engine, auth, target, ContextData(),
            *(ObjectType(ObjectIdentity(SCALARS[k])) for k in chunk),
        )
        if err_ind:
            raise SnmpError(str(err_ind))
        if err_status:
            raise SnmpError(f"{err_status.prettyPrint()} at index {err_index}")
        for key, (_oid, val) in zip(chunk, var_binds):
            raw[key] = _value(val)

    if raw.get("model") is None:
        raise SnmpError("Device does not expose SFOS-FIREWALL-MIB (not a Sophos firewall?)")

    # CPU load per core (HOST-RESOURCES-MIB); average across cores.
    loads: list[int] = []
    async for err_ind, err_status, _idx, var_binds in walk_cmd(
        engine, auth, target, ContextData(),
        ObjectType(ObjectIdentity(HR_PROCESSOR_LOAD)),
        lexicographicMode=False,
    ):
        if err_ind or err_status:
            break
        for _oid, val in var_binds:
            v = _value(val)
            if isinstance(v, int):
                loads.append(v)

    return _shape(raw, loads)


def _shape(raw: dict[str, Any], cpu_loads: list[int]) -> dict[str, Any]:
    """Turn raw OID values into the structure the entities use."""
    temp = raw.get("cpu_temperature")
    uptime = raw.get("uptime")
    return {
        "device": {
            "name":        raw.get("device_name"),
            "model":       raw.get("model"),
            "firmware":    raw.get("firmware"),
            "app_key":     raw.get("app_key"),
            "ips_version": raw.get("ips_version"),
        },
        "stats": {
            "uptime_seconds":  uptime / 100 if isinstance(uptime, int) else None,
            "cpu_used_pct":    round(sum(cpu_loads) / len(cpu_loads), 1) if cpu_loads else None,
            "cpu_cores":       len(cpu_loads) or None,
            "cpu_temperature": temp / 10 if isinstance(temp, int) and temp > 0 else None,
            "disk_capacity":   raw.get("disk_capacity"),
            "disk_used_pct":   raw.get("disk_used_pct"),
            "memory_capacity": raw.get("memory_capacity"),
            "memory_used_pct": raw.get("memory_used_pct"),
            "swap_capacity":   raw.get("swap_capacity"),
            "swap_used_pct":   raw.get("swap_used_pct"),
            "live_users":      raw.get("live_users"),
        },
        "ha_enabled": raw.get("ha_enabled") == 1,
        "services": {
            name: SERVICE_STATES.get(raw.get(f"service_{name}"))
            for name in SERVICES
            if raw.get(f"service_{name}") is not None
        },
        "licences": {
            key: {
                "label":  label,
                "status": LICENCE_STATES.get(raw.get(f"licence_{key}_status")),
                "expiry": parse_expiry(raw.get(f"licence_{key}_expiry")),
            }
            for key, label in LICENCES
            if raw.get(f"licence_{key}_status") is not None
        },
    }
