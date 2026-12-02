# Sophos Firewall for Home Assistant

A custom integration that brings a Sophos Firewall (SFOS) into Home Assistant. It works over the firewall's local XML API, plus SNMP if you turn it on. It is aimed at the firewall that runs your Home Assistant network.

The integration shows the firewall's rules, interfaces and MAC host objects as devices. It links Sophos host objects to the devices you already have in Home Assistant, using MAC addresses. It can enable or disable rules, and add hosts to or remove them from firewall rules. With SNMP it also reports firmware, health and license status.

> **This project is merging into [ha_sophos_fw](https://github.com/johnnyh1975/ha_sophos_fw).** Its features (MAC host devices, rule membership with the same safety checks, and more to follow) are being moved into that integration, which @hdcoffeeboy now co-maintains. New users should install ha_sophos_fw. This repository stays available until the move is complete, but new features will go into ha_sophos_fw.

> **Status: early (0.2.0).** Tested on one firewall: SFOS 22.0.1 MR-1, Home Edition virtual appliance, with Home Assistant 2026.11. Reports from other models and firmware versions are welcome.

> This project is not affiliated with or endorsed by Sophos. "Sophos" and the Sophos logo are trademarks of Sophos Ltd.

## Features

### Read (XML API)

| Sophos object | In Home Assistant |
|---|---|
| Firewall rules | One device per rule. **Enabled** switch. **MAC Host Members** sensor (members in the rule's source networks). Attributes: zones, networks, action, schedule, logging, web filter, app control, IPS, position. |
| NAT rules | One device per rule. **Enabled** switch. Attributes: translations, outbound interfaces, linked firewall rule. |
| Interfaces and VLANs | One device each. A connectivity sensor (diagnostic). Attributes: zone, IP, netmask, gateway, MTU, speed. |
| MAC hosts (single MAC) | One device each, **linked to any other Home Assistant device with the same MAC address** (UniFi, Shelly, ESPHome and so on). Sensors: the MAC, and the firewall rules the host belongs to. |
| MAC host lists | One device each, listing the MAC addresses. |

The integration polls the firewall every 60 seconds. Rules and objects whose names start with `#` or `[` are system or example objects and are skipped.

### Write (XML API)

- **Enable or disable** a firewall or NAT rule with its switch.
- **Add or remove a host** in a firewall rule's source networks, using the services below or the card.

Every write follows the same steps:

1. Read the whole rule from the firewall.
2. Change one field.
3. Send the whole rule back.
4. Read it again to check the result.

This keeps the rule's other settings, its position, and its rule-group membership. The integration refuses a change that would move a rule, or that would change what the rule matches:

- adding a host to a rule whose source is "Any", which would narrow the rule to that one host
- removing a rule's last source network, which would widen the rule to "Any"

> Writes are currently always enabled. Opt-in settings that keep the integration read-only until you allow writes are on the roadmap. Until then, use a firewall account with only the permissions you are comfortable giving Home Assistant.

### Firewall health and licenses (SNMP, optional)

When SNMP is turned on:

- **Firewall device:** model, firmware version, serial number (appliance key), a link to the web admin, and the firewall's hostname as the device name.
- **Sensors:** CPU usage (average of all cores), memory, swap and disk usage, last boot, IPS signature version, and CPU temperature on hardware that reports it.
- **Licenses:** status (`subscribed`, `evaluating`, `expired` and so on) and expiry date for each module: Base Firewall, Network Protection, Web Protection, Email Protection, Web Server Protection, Sandstorm, Enhanced Support, Enhanced Plus Support and Central Orchestration.
- **Services:** a problem sensor that turns on when any firewall service is dead or frozen. There is also a sensor for each service; these are disabled by default.

### Lovelace card

`sophos-rule-card` shows one firewall rule. It has an on/off toggle and a member list where you can add or remove MAC hosts.

## Requirements

- A Sophos Firewall running SFOS. Tested on 22.0.1. Other recent versions are expected to work.
- Home Assistant 2026.10 or later.
- Network access from Home Assistant to the firewall's web admin port (4444 by default) and, for SNMP, UDP 161.

## Installation

### HACS (custom repository)

1. In HACS, open the menu and choose **Custom repositories**.
2. Add `https://github.com/hdcoffeeboy/ha-sophos` with the category **Integration**.
3. Install **Sophos Firewall**, then restart Home Assistant.

### Manual

Copy `custom_components/sophos` into your Home Assistant `config/custom_components/` folder, then restart. Do not copy any `__pycache__` folders.

## Firewall setup

### XML API (required)

1. In the Sophos web admin, go to **Backup & firmware > API**.
2. Turn on **API configuration**.
3. Add your Home Assistant IP address under **Allowed IP address**.
4. Use an administrator account for the integration. A dedicated account is recommended, so you can audit and revoke it.

### SNMP (optional, recommended)

1. Go to **Administration > SNMP** and turn on the SNMP agent.
2. Add an **SNMPv3 user**:
   - Authentication: SHA256 or SHA512.
   - Encryption: AES.
   - Allowed hosts: your Home Assistant IP address.

   SNMPv2c with a community string also works, but it sends the community string unencrypted.
3. Go to **Administration > Device access** and tick **SNMP** for the zone Home Assistant is in.

## Configuration

1. Go to **Settings > Devices & services > Add integration > Sophos Firewall**.
2. Enter the firewall's host or IP address, the username, the password and the API port (default 4444).
3. To turn on SNMP, open the integration and choose **Configure**. Pick **SNMPv3** (recommended) or **SNMPv2c**, then enter the credentials. The integration tests the connection before it saves.

The same firewall cannot be added twice.

## Services

| Service | Fields | Effect |
|---|---|---|
| `sophos.add_to_rule` | `rule_name`, `network_name` | Adds a network object (for example a MAC host) to a firewall rule's source networks. |
| `sophos.remove_from_rule` | `rule_name`, `network_name` | Removes it again. |

Both use the exact Sophos object names, which are case-sensitive. A failure shows as an error in the UI and the rule is left unchanged.

```yaml
action: sophos.add_to_rule
data:
  rule_name: Allow_IoT_to_NAS
  network_name: Living_Room_TV
```

## Card

The integration serves the card at `/sophos_static/sophos-rule-card.js`. Add it once as a dashboard resource:

1. Go to **Settings > Dashboards**, open the menu and choose **Resources**.
2. Add the URL `/sophos_static/sophos-rule-card.js` with the type **JavaScript module**.

```yaml
type: custom:sophos-rule-card
entity: switch.allow_iot_to_nas_enabled   # the rule's "Enabled" switch
allow_toggle: true                        # show the on/off toggle
allow_member_management: true             # allow adding and removing members
```

After you update the integration, change the resource URL to `/sophos_static/sophos-rule-card.js?v=2` (increase the number each time) and hard-refresh your browser.

## Known limitations

- **No client list.** The XML API has no DHCP lease or connected-client data. Only devices with a MAC host object on the firewall appear. Use an integration such as UniFi to see every client.
- **No firmware update notices.** Neither the XML API nor SNMP reports whether new firmware is available. Only the installed version is shown.
- **Entities follow Sophos names.** Renaming a rule or host on the firewall creates a new entity. Rules and hosts added on the firewall appear after you reload the integration.
- **Membership counts only MAC hosts listed directly** in a rule's source networks. Groups, IP hosts and FQDN hosts are not resolved yet.
- **Rotating private MAC addresses** (for example on iPhones and iPads) will not match other integrations unless you turn them off on the device.
- **TLS certificate checks are off** for the API connection, because firewalls usually use a self-signed certificate.
- **The card has no visual editor**, and shows one rule at a time.

## Roadmap

- Opt-in write settings (manage rules, manage groups, create host records). Read-only by default.
- Membership through Home Assistant-managed `HA_` groups instead of editing rules directly.
- Create Sophos MAC host records from Home Assistant devices.
- Add and remove entities automatically when rules and hosts change on the firewall.
- Manual linking for devices with rotating MAC addresses.
- Card improvements: visual editor, device picker.

## Development

```bash
python -m venv venv && . venv/bin/activate
pip install -r requirements_test.txt
pytest
```

The tests cover the write safety logic (against a simulated firewall) and the config entry migration. Pushes run hassfest, HACS validation and the tests in GitHub Actions.

The `python_scripts/` folder holds the original standalone scripts that this integration replaces. They are kept for reference.

## License

MIT. See [LICENSE](LICENSE).
