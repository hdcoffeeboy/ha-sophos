"""Firewall system entities fed by SNMP: health, licences and services.

All attach to the hub "Sophos Firewall" device.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, UnitOfTemperature
from homeassistant.helpers.entity import DeviceInfo, EntityCategory
from homeassistant.helpers.update_coordinator import CoordinatorEntity
from homeassistant.util import dt as dt_util

from .const import CONF_HOST, DOMAIN

SERVICE_STATE_OPTIONS = [
    "untouched", "stopped", "initializing", "running",
    "exiting", "dead", "frozen", "unregistered",
]
SERVICE_PROBLEM_STATES = {"dead", "frozen"}
LICENCE_STATE_OPTIONS = [
    "none", "evaluating", "not_subscribed", "subscribed", "expired", "deactivated",
]


class SophosSystemEntity(CoordinatorEntity):
    """Base for SNMP entities on the hub device."""

    _attr_has_entity_name = True

    def __init__(self, coordinator, key: str, name: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.entry_id}_snmp_{key}"
        self._attr_name = name
        host = coordinator.entry.data[CONF_HOST]
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, host)})


class SophosStatSensor(SophosSystemEntity, SensorEntity):
    """A numeric health value from data['stats']."""

    def __init__(self, coordinator, key: str, name: str, *, unit: str | None = PERCENTAGE,
                 device_class: SensorDeviceClass | None = None,
                 category: EntityCategory | None = None, enabled: bool = True,
                 capacity_key: str | None = None) -> None:
        super().__init__(coordinator, key, name)
        self._key = key
        self._capacity_key = capacity_key
        self._attr_native_unit_of_measurement = unit
        self._attr_device_class = device_class
        self._attr_state_class = SensorStateClass.MEASUREMENT
        self._attr_entity_category = category
        self._attr_entity_registry_enabled_default = enabled

    @property
    def native_value(self) -> Any:
        return self.coordinator.data["stats"].get(self._key)

    @property
    def extra_state_attributes(self) -> dict | None:
        if self._capacity_key:
            return {"capacity_mb": self.coordinator.data["stats"].get(self._capacity_key)}
        if self._key == "cpu_used_pct":
            return {"cores": self.coordinator.data["stats"].get("cpu_cores")}
        return None


class SophosLastBootSensor(SophosSystemEntity, SensorEntity):
    """Last boot time, derived from uptime. Only moves on a real reboot."""

    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator) -> None:
        super().__init__(coordinator, "last_boot", "Last boot")
        self._boot: datetime | None = None

    @property
    def native_value(self) -> datetime | None:
        uptime = self.coordinator.data["stats"].get("uptime_seconds")
        if uptime is None:
            return None
        boot = (dt_util.utcnow() - timedelta(seconds=uptime)).replace(second=0, microsecond=0)
        # Ignore polling jitter; only change on a difference of over two minutes.
        if self._boot is None or abs((boot - self._boot).total_seconds()) > 120:
            self._boot = boot
        return self._boot


class SophosTextSensor(SophosSystemEntity, SensorEntity):
    """A diagnostic text value from data['device']."""

    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, key: str, name: str) -> None:
        super().__init__(coordinator, key, name)
        self._key = key

    @property
    def native_value(self) -> str | None:
        return self.coordinator.data["device"].get(self._key)


class SophosLicenceStatusSensor(SophosSystemEntity, SensorEntity):
    """Subscription status of one licence module."""

    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = LICENCE_STATE_OPTIONS
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, key: str, label: str) -> None:
        super().__init__(coordinator, f"licence_{key}", f"License {label}")
        self._key = key

    @property
    def native_value(self) -> str | None:
        return self.coordinator.data["licences"].get(self._key, {}).get("status")

    @property
    def extra_state_attributes(self) -> dict:
        expiry = self.coordinator.data["licences"].get(self._key, {}).get("expiry")
        return {"expiry_date": expiry.isoformat() if expiry else None}


class SophosLicenceExpirySensor(SophosSystemEntity, SensorEntity):
    """Expiry date of one licence module."""

    _attr_device_class = SensorDeviceClass.DATE
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, key: str, label: str) -> None:
        super().__init__(coordinator, f"licence_{key}_expiry", f"License {label} expiry")
        self._key = key

    @property
    def native_value(self):
        return self.coordinator.data["licences"].get(self._key, {}).get("expiry")


class SophosServiceSensor(SophosSystemEntity, SensorEntity):
    """State of one firewall service. Disabled by default."""

    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = SERVICE_STATE_OPTIONS
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator, service: str) -> None:
        super().__init__(coordinator, f"service_{service}",
                         f"Service {service.replace('_', ' ')}")
        self._service = service

    @property
    def native_value(self) -> str | None:
        return self.coordinator.data["services"].get(self._service)


class SophosServicesProblemSensor(SophosSystemEntity, BinarySensorEntity):
    """On when any firewall service is dead or frozen."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, coordinator) -> None:
        super().__init__(coordinator, "services_problem", "Services")

    def _problems(self) -> list[str]:
        return sorted(
            name for name, state in self.coordinator.data["services"].items()
            if state in SERVICE_PROBLEM_STATES
        )

    @property
    def is_on(self) -> bool:
        return bool(self._problems())

    @property
    def extra_state_attributes(self) -> dict:
        services = self.coordinator.data["services"]
        return {
            "problem_services": self._problems(),
            "running": sum(1 for s in services.values() if s == "running"),
            "not_running": sorted(n for n, s in services.items() if s != "running"),
        }


def build_sensors(coordinator) -> list[SensorEntity]:
    """Sensor entities for the data the firewall actually returned."""
    data = coordinator.data
    stats = data["stats"]
    entities: list[SensorEntity] = [
        SophosLastBootSensor(coordinator),
        SophosTextSensor(coordinator, "ips_version", "IPS signature version"),
    ]
    stat_defs: list[tuple[str, str, dict]] = [
        ("cpu_used_pct", "CPU usage", {}),
        ("memory_used_pct", "Memory usage", {"capacity_key": "memory_capacity"}),
        ("swap_used_pct", "Swap usage",
         {"capacity_key": "swap_capacity", "category": EntityCategory.DIAGNOSTIC}),
        ("disk_used_pct", "Disk usage", {"capacity_key": "disk_capacity"}),
        ("cpu_temperature", "CPU temperature",
         {"unit": UnitOfTemperature.CELSIUS, "device_class": SensorDeviceClass.TEMPERATURE}),
        ("live_users", "Live users",
         {"unit": None, "category": EntityCategory.DIAGNOSTIC, "enabled": False}),
    ]
    for key, name, kwargs in stat_defs:
        if stats.get(key) is not None:
            entities.append(SophosStatSensor(coordinator, key, name, **kwargs))

    for key, lic in data["licences"].items():
        entities.append(SophosLicenceStatusSensor(coordinator, key, lic["label"]))
        if lic["expiry"] is not None:
            entities.append(SophosLicenceExpirySensor(coordinator, key, lic["label"]))

    for service in data["services"]:
        entities.append(SophosServiceSensor(coordinator, service))
    return entities


def build_binary_sensors(coordinator) -> list[BinarySensorEntity]:
    return [SophosServicesProblemSensor(coordinator)]
