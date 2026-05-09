#!/usr/bin/env python3
"""
sophos_modify_network.py

Add or remove a network host from the SourceNetworks of a Sophos firewall rule,
preserving the rule's position and group membership.

Credentials can be supplied via arguments or a config file (default: sophos.conf
in the same directory as this script).

Config file format (INI):
    [sophos]
    host = 192.168.0.1
    username = YOUR_USER
    password = YOUR_PASSWORD

Usage:
    python3 sophos_modify_network.py --rule RULE_NAME --network NETWORK_NAME --action add|remove
    python3 sophos_modify_network.py --config /path/to/sophos.conf --rule RULE_NAME --network NETWORK_NAME --action add|remove
    python3 sophos_modify_network.py --host 192.168.0.1 --user USER --password PASS --rule RULE_NAME --network NETWORK_NAME --action add|remove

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


def get_rule(host, username, password, rule_name):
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
    return sophos_request(host, payload)


def set_rule(host, username, password, rule_name, policy_type, networks, position, after_name):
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
    return sophos_request(host, payload)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Modify SourceNetworks on a Sophos firewall rule."
    )
    parser.add_argument("--config",     default=DEFAULT_CONFIG, help=f"Path to config file (default: {DEFAULT_CONFIG})")
    parser.add_argument("--host",       help="Firewall IP or hostname (overrides config file)")
    parser.add_argument("--user",       help="API username (overrides config file)")
    parser.add_argument("--password",   help="API password (overrides config file)")
    parser.add_argument("--rule",       required=True, help="Firewall rule name (case-sensitive)")
    parser.add_argument("--network",    required=True, help="Network/host object name to add or remove")
    parser.add_argument("--action",     required=True, choices=["add", "remove"], help="add or remove")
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
    print(f"Fetching rule '{args.rule}'...")
    response_xml = get_rule(host, username, password, args.rule)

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
    rule_el = root.find("FirewallRule")
    if rule_el is None:
        print(f"ERROR: Rule '{args.rule}' not found.", file=sys.stderr)
        sys.exit(1)

    policy_type = rule_el.findtext("PolicyType", "Network")
    position    = rule_el.findtext("Position", "")
    after_name  = rule_el.findtext("After/Name", "")

    # Get existing SourceNetworks
    existing = [n.text for n in rule_el.findall("NetworkPolicy/SourceNetworks/Network") if n.text]
    print(f"Current SourceNetworks: {existing}")
    print(f"Rule position: {position}" + (f", after: '{after_name}'" if after_name else ""))

    # Apply add or remove
    if args.action == "add":
        if args.network in existing:
            print(f"'{args.network}' is already in SourceNetworks. No change made.")
            sys.exit(0)
        updated = existing + [args.network]
    else:
        if args.network not in existing:
            print(f"'{args.network}' is not in SourceNetworks. No change made.")
            sys.exit(0)
        updated = [n for n in existing if n != args.network]

    print(f"Updated SourceNetworks: {updated}")

    # --- Set updated rule ---
    print("Applying changes...")
    set_response = set_rule(host, username, password, args.rule, policy_type, updated, position, after_name)

    try:
        set_root = ET.fromstring(set_response)
    except ET.ParseError as e:
        print(f"ERROR: Could not parse Set response: {e}", file=sys.stderr)
        sys.exit(1)

    status_el = set_root.find("FirewallRule/Status")
    if status_el is not None:
        code    = status_el.get("code", "")
        message = status_el.text or ""
        if code == "200":
            print(f"Success: {message}")
        else:
            print(f"ERROR [{code}]: {message}", file=sys.stderr)
            sys.exit(1)
    else:
        print("WARNING: Unexpected response structure:")
        print(set_response)


if __name__ == "__main__":
    main()