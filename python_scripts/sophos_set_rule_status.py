#!/usr/bin/env python3
"""
sophos_set_rule_status.py

Enable or disable a Sophos firewall rule or NAT rule while preserving its position.

Credentials can be supplied via arguments or a config file (default: sophos.conf
in the same directory as this script).

Config file format (INI):
    [sophos]
    host = 192.168.0.1
    username = YOUR_USER
    password = YOUR_PASSWORD

Usage:
    python3 sophos_set_rule_status.py --rule RULE_NAME --status enable|disable
    python3 sophos_set_rule_status.py --rule RULE_NAME --status enable|disable --type NATRule
    python3 sophos_set_rule_status.py --config /path/to/sophos.conf --rule RULE_NAME --status enable|disable
    python3 sophos_set_rule_status.py --host 192.168.0.1 --user USER --password PASS --rule RULE_NAME --status enable|disable

--type defaults to FirewallRule. Use NATRule for NAT rules.
--status query prints 'on' or 'off' to stdout and exits, for use with command_line sensors.
Arguments override config file values if both are supplied.
"""

import argparse
import configparser
import os
import sys
import urllib.request
import urllib.parse
import ssl
import xml.etree.ElementTree as ET


DEFAULT_CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sophos.conf")


def load_config(config_path):
    config = configparser.ConfigParser()
    if os.path.exists(config_path):
        config.read(config_path)
    return config


def sophos_request(host, payload, verify_ssl=False):
    url = f"https://{host}:4444/webconsole/APIController"
    data = urllib.parse.urlencode({"reqxml": payload}).encode("utf-8")
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    with urllib.request.urlopen(req, context=ctx) as response:
        return response.read().decode("utf-8")


def get_rule(host, username, password, rule_name, rule_type):
    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Get>
    <{rule_type}>
      <Filter>
        <key name="Name" criteria="=">{rule_name}</key>
      </Filter>
    </{rule_type}>
  </Get>
</Request>"""
    return sophos_request(host, payload)


def set_status(host, username, password, rule_name, rule_type, policy_type, status, position, after_name):
    if position == "After" and after_name:
        position_xml = f"""  <Position>After</Position>
  <After>
    <Name>{after_name}</Name>
  </After>"""
    else:
        position_xml = f"  <Position>{position}</Position>"

    # PolicyType is only relevant for FirewallRule
    policy_type_xml = f"\n      <PolicyType>{policy_type}</PolicyType>" if rule_type == "FirewallRule" else ""

    payload = f"""<Request>
  <Login>
    <Username>{username}</Username>
    <Password>{password}</Password>
  </Login>
  <Set>
    <{rule_type}>
      <Name>{rule_name}</Name>{policy_type_xml}
{position_xml}
      <Status>{status}</Status>
    </{rule_type}>
  </Set>
</Request>"""
    return sophos_request(host, payload)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Enable or disable a Sophos firewall or NAT rule, preserving its position."
    )
    parser.add_argument("--config",     default=DEFAULT_CONFIG, help=f"Path to config file (default: {DEFAULT_CONFIG})")
    parser.add_argument("--host",       help="Firewall IP or hostname (overrides config file)")
    parser.add_argument("--user",       help="API username (overrides config file)")
    parser.add_argument("--password",   help="API password (overrides config file)")
    parser.add_argument("--type",       default="FirewallRule", help="Rule type: FirewallRule or NATRule (default: FirewallRule)")
    parser.add_argument("--rule",       required=True, help="Rule name (case-sensitive)")
    parser.add_argument("--status",     required=True, choices=["enable", "disable", "query"], help="enable, disable, or query")
    parser.add_argument("--verify-ssl", action="store_true", default=False, help="Verify SSL certificate")
    return parser.parse_args()


def main():
    args = parse_args()

    # Load config file, then override with any explicit arguments
    config = load_config(args.config)
    sophos = config["sophos"] if "sophos" in config else {}

    host     = args.host     or sophos.get("host")
    username = args.user     or sophos.get("username")
    password = args.password or sophos.get("password")

    missing = [name for name, val in [("host", host), ("username", username), ("password", password)] if not val]
    if missing:
        print(f"ERROR: Missing required values: {', '.join(missing)}. Supply via config file or arguments.", file=sys.stderr)
        sys.exit(1)

    # --- Get current rule ---
    print(f"Fetching {args.type} '{args.rule}'...", file=sys.stderr)
    response_xml = get_rule(host, username, password, args.rule, args.type)

    try:
        root = ET.fromstring(response_xml)
    except ET.ParseError as e:
        print(f"ERROR: Could not parse response XML: {e}", file=sys.stderr)
        sys.exit(1)

    # Check login
    login_status = root.findtext("Login/status", "")
    if "Successful" not in login_status:
        print(f"ERROR: Authentication failed: {login_status}", file=sys.stderr)
        sys.exit(1)

    # Find the rule
    rule_el = root.find(args.type)
    if rule_el is None:
        print(f"ERROR: {args.type} '{args.rule}' not found.", file=sys.stderr)
        sys.exit(1)

    policy_type    = rule_el.findtext("PolicyType", "Network")
    position       = rule_el.findtext("Position", "")
    after_name     = rule_el.findtext("After/Name", "")
    current_status = rule_el.findtext("Status", "")

    # --- Query mode: print status to stdout and exit ---
    if args.status == "query":
        print("on" if current_status == "Enable" else "off")
        sys.exit(0)

    print(f"Current status: {current_status}", file=sys.stderr)
    print(f"Rule position: {position}" + (f", after: '{after_name}'" if after_name else ""), file=sys.stderr)

    # Normalise to Sophos capitalisation
    new_status = "Enable" if args.status == "enable" else "Disable"

    if current_status == new_status:
        print(f"Rule is already {new_status}d. No change made.", file=sys.stderr)
        sys.exit(0)

    # --- Set new status ---
    print(f"Setting status to '{new_status}'...", file=sys.stderr)
    set_response = set_status(host, username, password, args.rule, args.type, policy_type, new_status, position, after_name)

    try:
        set_root = ET.fromstring(set_response)
    except ET.ParseError as e:
        print(f"ERROR: Could not parse Set response: {e}", file=sys.stderr)
        sys.exit(1)

    status_el = set_root.find(f"{args.type}/Status")
    if status_el is not None:
        code    = status_el.get("code", "")
        message = status_el.text or ""
        if code == "200":
            print(f"Success: {message}", file=sys.stderr)
        else:
            print(f"ERROR [{code}]: {message}", file=sys.stderr)
            sys.exit(1)
    else:
        print("WARNING: Unexpected response structure:", file=sys.stderr)
        print(set_response, file=sys.stderr)


if __name__ == "__main__":
    main()