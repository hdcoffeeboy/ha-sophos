"""Constants for the Sophos Firewall integration."""

DOMAIN = "sophos"

DEFAULT_PORT = 4444
DEFAULT_SCAN_INTERVAL = 60

CONF_HOST = "host"
CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_PORT = "port"
# SNMP options (set in the options flow)
CONF_SNMP_VERSION = "snmp_version"          # "v3", "v2c" or "disabled"
CONF_SNMP_PORT = "snmp_port"
CONF_SNMP_COMMUNITY = "snmp_community"
CONF_SNMP_USER = "snmp_user"
CONF_SNMP_AUTH_PROTOCOL = "snmp_auth_protocol"
CONF_SNMP_AUTH_KEY = "snmp_auth_key"
CONF_SNMP_PRIV_PROTOCOL = "snmp_priv_protocol"
CONF_SNMP_PRIV_KEY = "snmp_priv_key"

SNMP_DISABLED = "disabled"
DEFAULT_SNMP_PORT = 161
DEFAULT_SNMP_SCAN_INTERVAL = 60
