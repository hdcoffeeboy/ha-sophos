# ha-sophos: status and hand-over

Custom Home Assistant integration for Sophos Firewall (SFOS, XML API). Private GitHub repo `ha-sophos`. Version 0.1.0, working on the owner's live HA instance. Not tested elsewhere.

## Working style (owner preferences)

- Owner is not a coder. Give complete files, not fragments. Most bugs so far were paste errors: wrong indentation, duplicate blocks, files not copied.
- Be direct. Do not state certainty you lack. Stay with the likely fix before switching approach. If blocked, say what research or access is needed.
- Commit only proven changes. Update `docs/ha_configuration.md` when YAML config changes.
- Never put credentials, IPs or personal device names in the repo or docs.

## Environment

- Dev on Mac, Python 3.9.6 locally. HA OS runs Python 3.14.
- Deploy: copy `custom_components/sophos/` to `/config/custom_components/sophos/` over Samba, then restart HA.
- HA terminal has no Python and no docker. `curl` is available.
- Legacy scripts live in `/config/python_scripts/`.

## Repo layout

```
custom_components/sophos/
  __init__.py       setup, parent device, static path, services
  api.py            sophos_request, get_firewall_rule_element, set_firewall_rule_status
  binary_sensor.py  SophosDataUpdateCoordinator + interface/VLAN sensors
  config_flow.py    host, username, password, port (default 4444)
  const.py  strings.json  services.yaml  manifest.json  brand/icon.png
  firewall_rule.py  nat_rule.py  interface.py  vlan.py  mac_host.py
  sensor.py         MAC host + membership sensors
  switch.py         firewall and NAT rule switches
  services.py       add_to_rule, remove_from_rule
  www/sophos-rule-card.js
python_scripts/     sophos_set_rule_status.py, sophos_modify_network.py, sophos.conf.example
docs/               ha_configuration.md, API observations
```

## What works

- Parent "Sophos Firewall" device. Child devices (via_device) for firewall rules, NAT rules, interfaces, VLANs and MAC hosts.
- Coordinator polls every 60s: firewall rules, NAT rules, interfaces, VLANs, MAC hosts.
- Firewall and NAT rule `switch` ("Enabled", CONFIG). Firewall toggle replays the full rule XML with only `<Status>` changed (verified: no fields lost).
- Interface and VLAN `binary_sensor` (CONNECTIVITY, DIAGNOSTIC). "Connected..." counts as on. The WAN is the only telemetry available.
- MAC Host sensor. Single-MAC hosts merge into the existing HA device by MAC, using a connections-only `DeviceInfo`. MAC lists become group devices.
- Membership sensors: `MAC Host Members` on each rule (`sensor.<rule_slug>_mac_host_members`) and `Firewall Rule Membership` on each MAC host.
- Services `sophos.add_to_rule` / `remove_from_rule` (`rule_name`, `network_name` = Sophos MAC host name). Both refresh the coordinator afterwards.
- `sophos-rule-card`: single rule, with `allow_toggle` and `allow_member_management`. Loading overlay while an action runs.

## Sophos API findings

- `POST https://host:4444/webconsole/APIController`, form field `reqxml`. Responses are XML. Get supports `<Filter><key name="Name" criteria="=">`.
- `Set` replaces. Omitted fields are cleared. Omitting `<SourceNetworks>` wiped the members. A full replay keeps rule order and rule-group membership (verified 2026-11-28).
- "Any" for zones or networks means the element is absent. Parsers map absent to `["Any"]`.
- A FirewallRule Set needs `<PolicyType>`. Position/After must be resent or the rule moves. Rule-group membership is not exposed, so a Set drops the rule out of its group (order is kept).
- Names starting `#` or `[` are system or example rules and are skipped.
- The WAN interface response contains PPPoE credentials. Never expose them as attributes.
- No client or DHCP list or live stats over the API. psmon is SSH only.

## Known issues, priority order

1. **`services.py` still does a partial Set** (PolicyType, Position, SourceNetworks only). It probably clears other fields (zones, destination, services). Fix: fetch full element, change only SourceNetworks, replay, using `api.py`. A rule's source list was emptied unexplained during early testing, and this may be related.
2. **NAT switch uses a partial Set** (`switch.py` `_set_rule_status`). Not verified safe. Apply the same full-replay approach.
3. XML is built by f-string with no escaping. Names containing `&` or `<` will break requests. Use `xml.sax.saxutils.escape` or ElementTree.
4. Request code is duplicated in every module. Move to `api.py`. Each poll logs in 5 times. Move the coordinator out of `binary_sensor.py` into `coordinator.py`.
5. Debug logging to remove: `sensor.py` (entity loop), `mac_host.py` (logs every connection). `device_info` does a registry scan on every call. Resolve the match once.
6. TLS verification is disabled. Consider an option.
7. Services register per entry and use the last entry's config. This breaks with multiple firewalls. They are also removed on unload without checking other entries.
8. Unique IDs are slugs of rule names. A rename creates a new entity.
9. The card has no visual editor. The Lovelace resource is added manually (`/sophos_static/sophos-rule-card.js`, JavaScript module). Only the static path is auto-registered.
10. A plain "Set" fix history: early member loss was blamed on the card's render loop. The real cause was the switch's partial Set.

## Roadmap

- **Create a MAC host from an HA device** (original goal, not built): if no host exists for a device's MAC, create one with a description marking it integration-made, then resync.
- Name sync service (`sophos_name` vs the HA device name).
- "Member of" attribute on devices for MAC lists. Add/remove for lists.
- Promote selected attributes to entities (for example WAN IP). The owner has a list.
- Options flow (scan interval), reauth flow.
- Card: visual editor, more cards, device picker.
- Public release: README, hacs.json, real `codeowners`, tests, tidy docs.
- Retire the legacy HA YAML (`command_line` sensor, `shell_command`, `script.sophos_set_rule`, template switch) once the integration is trusted. It holds credentials in `configuration.yaml`.

## HA gotchas learned

- Renaming a platform file needs a full restart. Re-adding the integration clears stale device registry entries.
- `services.yaml` is required. `register_services` must be async (`async_register`).
- Static paths use `StaticPathConfig` with `async_register_static_paths`. Icon path: `brand/icon.png`.
- Browser caches the card. Bump `?v=N` on the resource URL, hard refresh.
- HA stores MACs lowercase. Compare case-insensitively.
- Template switch YAML is now `template: - switch:` with `state:`, `turn_on`/`turn_off` as action lists.
- The device name is set only at creation. HA will not rename it later.

---

## Claude Code review (2026-11-27)

First Claude Code session. Code read in full; nothing run or changed. Claude Code edits files in place, so the "paste errors" risk above no longer applies.

### Faults found (new, not in Known issues above)

1. **NAT switch always sends an empty `<Position>`.** `nat_rule.get_nat_rules` never parses `Position` / `After`, so `switch.py` `_set_status` passes `""`. Together with the partial Set (issue 2), this probably moves or damages the rule. Treat the NAT switch as unsafe until fixed.
2. **Static path re-registered on every setup** (`__init__.py`). Reloading the entry or adding a second firewall will likely fail with a duplicate-route error. Register once, in `async_setup` or guarded by a flag in `hass.data`.
3. **Orphan code in `__init__.py` lines 73-80**: a stray module-level `def __init__` copied from `sensor.py`. Delete it.
4. **Dead code that would crash**: `SophosFirewallRuleSensor` and `SophosNATRuleSensor` call `rule.findtext()` on a dict. They are not instantiated now. Delete them or fix them.
5. **The card reads attributes that do not exist.** It reads `policy_type`, `source_zones` and `dest_zones` from the switch, but the switch has no `extra_state_attributes`, so the zone line is always blank. It also guesses the rule name from `friendly_name` and the member sensor from the entity_id slug. Both break if the user renames either entity. Fix: add `rule_name` and the rule attributes to the switch, and let the card read them.
6. **The card rebuilds its member list and dropdown on every HA state change** (any entity, system-wide). An open dropdown resets while the user is choosing. It also scans all states each time. Re-render only when the rule's own entities change.
7. **The card inserts names into `innerHTML` unescaped.** A `"` or `<` in a name breaks the markup. Service errors are swallowed, so failures are silent.
8. **Unique IDs and device identifiers ignore the config entry.** Two firewalls with the same rule name collide. A host/IP change orphans every device. Prefix with `entry.entry_id`, or the firewall serial if the API exposes it.
9. **MAC comparison uses `.lower()` only.** If Sophos returns `AA-BB-...` (hyphens), it never matches HA's `aa:bb:...`. Use `dr.format_mac()` on both sides.
10. **Entities are created only at setup.** New rules or hosts need a reload. Deleted ones stay as "off" or "unknown" instead of becoming unavailable. UniFi adds and removes entities on each coordinator update.
11. **Membership only counts MAC hosts listed directly in SourceNetworks.** MAC lists, IP hosts, FQDN hosts and host groups are ignored, so "Firewall Rule Membership" can under-report. `docs/project_roadmap.md` claims "Source network membership" is in Phase 3, but it is partly built.
12. **The config flow has no `unique_id`**, so the same firewall can be added twice. The `already_configured` string exists but is never used.
13. The password and other fields are put into the XML unescaped (extends issue 3). A password containing `&` or `<` breaks login.
14. **Each poll makes 5 sequential logins and requests.** The XML API accepts several entities in one `<Get>`, so one request per poll is possible.
15. `docs/project_roadmap.md` is out of date compared with this file. Merge it into this file or remove it.

### Design questions for the owner

1. **Device linking model.** UniFi links clients through `device_tracker` (`ScannerEntity` with `mac_address`). HA core then attaches the entity to an existing device by MAC without creating new devices. Sophos has no client or presence data, so a tracker would have no real state. Options: (a) keep the sensor with a connections-only `DeviceInfo` (current), (b) add the Sophos identifiers to the matched device, (c) a tracker that is always "unknown". Which matters more: a clean device page, or no orphan devices?
2. **Unmatched MAC hosts.** Should they create standalone devices (current), or create nothing until another integration provides the device? UniFi creates devices only for its own hardware.
3. **What is the unit of membership?** Only single MAC hosts, or also MAC lists, IP hosts and groups? Should "add device to rule" add the host to a group that the rule already uses (fewer rule rewrites, less risk), rather than editing each rule's SourceNetworks?
4. **Destination networks / NAT.** Membership management covers firewall rule *source* networks only. Do you want destination networks, and NAT original source/destination too? (The brief mentions NAT rules.)
5. **Rule groups.** A Set drops the rule out of its group. Is that acceptable for now, or a blocker before writes are trusted?
6. **Write safety.** Before writes, should every write re-read the rule and check that only the intended field changed? Should there be an opt-in "allow writes" option in the config flow?
7. **Creating records from HA devices.** Which object types: MAC host only, or also IP host (from the device's IP)? What naming rule? How should the integration mark records it created (description tag)? Should deletion be allowed?
8. **Multiple firewalls.** Is this a real need? It decides how much of issues 7/8 and fault 8 to fix now.
9. **Public release (HACS) or private only?** This decides how much effort goes into tests, translations and the card editor.
10. **Is a live test firewall available?** One you can break safely, or only production? This decides how write changes get verified.

### Owner decisions (2026-11-27)

- **Current linking (clarified):** no presence tracker. A MAC host sensor uses a connections-only `DeviceInfo` when a matching HA device exists. Otherwise it creates its own Sophos device.
- **Unmatched hosts:** keep creating standalone devices. Sophos only gives reserved or host-record clients, not every DHCP client. Full UniFi-style client discovery is not expected.
  - Change: always include the MAC `connections` along with our identifier. If our device is created first, HA can then merge when UniFi or ESPHome later registers the same MAC. Today the merge works only if the other device already exists at startup.
  - Research: check whether the API exposes DHCP leases or static bindings (`DHCPServer`, `DHCPBinding` or similar) as extra hosts.
- **Membership via HA-managed groups:** HA never edits a rule's network list directly. On the first change from HA, create a group (fixed name prefix plus a "Managed by Home Assistant" description), add the device(s) to it, and add the group to the rule once. After that, HA only edits group members.
- **Coverage:** expose everything the API allows (source and destination networks, NAT fields). Decide later which parts are read-only and which can be managed.
- **Rule order is critical. Rule-group loss is a known limitation** if it cannot be avoided. Research: whether a `FirewallRuleGroup` entity can be read or set through the XML API so a rule can be put back into its group.
- **Read-only by default.** Add Options flow toggles: Manage Rules, Manage Groups, Create Host Records. Services and card controls check these toggles and are hidden or refused when a toggle is off.
- **Created host records:** keyed by MAC. Created only when no Sophos record has that MAC. Name taken from the HA device (`name_by_user`, else `name`), with no prefix. The "created by HA" marker goes in the description, not the name.
  - Ambiguities still to settle: devices with several MACs, the same MAC on more than one device, devices without a MAC, a name that already exists on Sophos, and Sophos name rules (allowed characters, length).
- **Host records: one per MAC.** Covers laptops with ethernet and Wi-Fi, and devices that span VLANs, where different rules may apply. A name clash on Sophos gets a suffix. HA-managed groups are named `HA_<rule name>`, with the description "Managed by Home Assistant".
- **Manual linking for rotating or private MACs (iPads etc.):** add a `sophos.link_device` service, plus a card control later. It adds the Sophos host's MAC to the chosen HA device with `device_registry.async_update_device(merge_connections=...)`. The existing MAC matching then attaches the host to that device. Unlink with `new_connections`. Keep a record in the entry options so the link can be rebuilt.
- **Single firewall first.** Unique IDs and device identifiers must include the firewall serial or ID (or entry_id as fallback), so a second firewall can coexist.

### To-do (proposed order)

1. ~~Fix the safety faults: full-replay Set for services and the NAT switch (issues 1-2, fault 1). Escape XML (issue 3, fault 13).~~ Done 2026-11-27, but **not yet tested on the live firewall**. See the session log.
2. Consolidate into `api.py` (one client class, one login per poll, TLS option) and `coordinator.py`. Delete the dead code (faults 3-4).
3. Add a stable unique ID scheme keyed by the firewall serial or ID, plus a config flow `unique_id` (fault 8, fault 12). This is a breaking change, so do it before anyone else installs the integration.
3a. Add an Options flow with the management toggles. Default everything to read-only.
3b. Always include MAC `connections` in the MAC host `DeviceInfo`.
4. Register the static path and services once, with the target firewall as a parameter (fault 2, issue 7).
5. Add and remove entities dynamically (fault 10). Use `format_mac` (fault 9).
6. Card: read real attributes, stable lookups, targeted re-render, escaping, error toasts (faults 5-7).
7. Add a basic test setup (pytest-homeassistant-custom-component), with recorded XML fixtures for the parsers and Set builders.
8. Build HA-managed groups and switch the add/remove services to use them.
9. Create MAC host records from HA devices (rules above).
10. Add read-only coverage of destination networks and NAT fields. Add a reauth flow.

## Session log

### 2026-11-27: safe writes (uncommitted, awaiting live test)

- `api.py` rewritten. All requests are built with ElementTree, so names and credentials are escaped. Login failures and request-level errors now raise `SophosError` / `SophosAuthError`. Messages show in the HA UI.
- New `update_entity` read-modify-write, used by every write:
  - Gets the full element.
  - Refuses to write if the element has no `<Position>`.
  - Sets the full element back.
  - Gets it again. Raises if the position changed. Logs a warning if any other field differs from what was sent.
- Firewall and NAT switches both use `set_rule_status` (full replay). The old partial Set is gone.
- `add_to_rule` / `remove_from_rule` use `modify_firewall_rule_source_networks` (full replay). They also handle UserPolicy rules. Guardrails:
  - Refuses to add to a rule whose source is "Any", because that would narrow the rule to one host.
  - Refuses to remove the last source network, because that would open the rule to "Any".
- `get_entity` checks the returned Name. A "No. of records Zero" response is no longer treated as a rule.
- All GETs and the config flow go through `api.get_entities`. Removed: the duplicated urllib code, the dead `SophosFirewallRuleSensor` / `SophosNATRuleSensor`, and the orphan code in `__init__.py`. Rule data now includes `position` and `after_name`.
- Offline tests against a simulated firewall pass. That test script is not in the repo yet (to-do 7).

**Live test checklist before committing:**
1. Restart HA. The integration loads, and all entities and devices are still present.
2. Toggle a firewall rule off and on. Check that it keeps its position and all its fields in the Sophos UI. Check the HA log for "differs from what was sent" warnings.
3. Toggle a NAT rule. If it is refused with "no <Position>", the NAT API omits position and needs another approach. Report back.
4. Add a host to a rule, then remove it. Check the rule's zones, destinations and services are unchanged.
5. Try removing the only host from a single-host rule. The UI should show the refusal error.

### 2026-11-27: MAC host device naming (uncommitted)

- Seen on HA 2026.11.3: matched MAC host devices were named after the config entry title ("Sophos Firewall (<ip>)").
- Cause: when a match was found, the code sent a connections-only `DeviceInfo` with no name. Current HA no longer merges devices across integrations. It creates a separate device, linked to the others by MAC, and gives a nameless new device the entry title.
- Fix: `mac_host.mac_host_device_info()` always sends identifiers, name, model and via_device. Single-MAC hosts also send a MAC connection, normalised with `dr.format_mac` (fixes review fault 9). Both MAC host entities use it. The registry scan and debug logging are removed (part of issue 5).
- Model change: Sophos MAC hosts are their own devices, shown as *linked* to UniFi, Shelly and other devices with the same MAC. HA no longer merges them. The manual-link plan for rotating MACs still applies: add the Sophos MAC to the HA device's connections.
- Not verified: whether existing devices pick up the new name on restart. If they don't, rename them in the UI or re-add the entry.
- Never copy `__pycache__` to HA. A local `__pycache__` caused Finder error -8062 over SMB. If Finder fails, copy the folder's contents into an empty `sophos` folder.

### 2026-11-28: live test results and timeout fix (uncommitted)

Live results for the safe-write changes:
- MAC host devices renamed correctly on restart.
- Firewall rule toggle off and on: applied, rule order kept, **and the rule stayed in its rule group**. The earlier "a Set drops the rule from its group" was caused by the partial Set. A full replay keeps the group. Update the API findings.
- NAT rule toggle: applied, order kept. NAT Get does include `<Position>`.
- `add_to_rule` on an "Any" rule was refused as designed. `add_to_rule` on a populated rule was applied.
- Every write reported "The read operation timed out" in HA, though the write had been applied. Cause: the Set reply arrives only after the firewall applies the config, which takes more than 10 s. Polls during that time also time out, so entities briefly went unavailable.
- While a change was being saved in the Sophos UI, the card showed the rule as OFF for about 30 s.

Fix:
- `READ_TIMEOUT` is 30 s and `WRITE_TIMEOUT` is 60 s.
- If a Set times out, the integration re-reads the rule up to 6 times, 5 s apart, until the intended change is visible. Visible means success. Not visible raises "timed out and the change is not visible".
- Rule switches report *unavailable* (not off) when the rule is missing from a poll.
- Offline tests cover the timeout paths.
- Still to retest live: toggle and add/remove should no longer show an error.
- Card to-do: show an unavailable state, not "off".

### 2026-11-28: faster UI after writes (uncommitted)

- Live test of the timeout fix: no errors. But the card spinner ran 30-60 s, and once showed the stale state for a couple of seconds before correcting itself.
- Cause: each write was followed by a full 5-request coordinator refresh, which is slow while the firewall applies the change. The refresh request is also debounced (10 s cooldown). When debounced, the action returned with no new data.
- Fix:
  - `update_entity` returns the element as read back. `set_rule_status` returns the confirmed Status. `modify_firewall_rule_source_networks` returns the confirmed source networks (or None if nothing changed).
  - New `coordinator.async_patch_item()` puts those values into the cached data with `async_set_updated_data`. The switches and services no longer call `async_request_refresh`.
  - The card calls `updateState()` when an action finishes.
- Remaining wait is mostly Sophos applying the change.
- Retest: bump the card resource `?v=N` and hard refresh, so the browser loads the new card.

### 2026-11-29: research on firewall device info, licences and firmware (no code)

Request: show the model, serial, licence, subscriptions and firmware version on the hub device, plus firmware update notification and install.

Findings (web research, not tested on the owner's firewall):
- **The XML API probably cannot provide these.** On SFOS 22 it is reported to reject SystemInfo / System / SystemStatus with error 529. It is a configuration API.
  - Possible small wins, to test with curl: the `APIVersion` attribute on `<Response>` (tracks the firmware version), and the hostname (from `AdminSettings` / `HostnameSettings`).
- **SNMP (SFOS-FIREWALL-MIB, enterprise 2604) has most of it:**
  - `sfosDeviceName`, `sfosDeviceType` (model), `sfosDeviceFWVersion` (`.1.3.6.1.4.1.2604.5.1.1.3`), `sfosDeviceAppKey` (`.1.3.6.1.4.1.2604.5.1.1.4`).
  - Per-module licence status and expiry, e.g. base firewall `.1.3.6.1.4.1.2604.5.1.5.1.1` / `.1.2`, web protection `.5.3.x`.
  - Possibly uptime, CPU, memory and disk.
  - Read-only. Needs SNMP turned on in Sophos (prefer v3) and `pysnmp` as a requirement. HA's own SNMP integration already uses pysnmp.
  - Verify the OIDs against the MIB downloaded from the owner's firewall.
- **Sophos Central API:**
  - Firewall list: serial, model, firmware.
  - Licensing API: subscriptions.
  - A firmware upgrade check exists (a third-party tool uses it). No official upgrade endpoint has been confirmed.
  - Needs the firewall managed in Central (SFOS 22 MR2+), API credentials, and an internet dependency.
- **Firmware install from HA:** not possible with the XML API or SNMP. Only Central can do it, if at all.
  - Installing a firewall firmware upgrade from HA would take down HA's own network path. Recommend notify-only: an `update` entity with no install, unless Central supports scheduling.

Owner questions:
1. Is SNMP on the firewall acceptable (v3, LAN-only)?
2. Is the firewall managed in Sophos Central?
3. Is notify-only acceptable for firmware?

Proposed build once answered:
- Hub device: model, serial, `sw_version` = firmware, `configuration_url`.
- Diagnostic sensors: licence status and expiry per module.
- `update` entity: installed version from SNMP or `APIVersion`. Latest version from Central only.
- Optional: uptime, CPU, memory and disk sensors.
- This links to the ID scheme to-do: the serial (or appliance key) is the natural stable ID for the firewall.

Owner answers (2026-11-29):
- SNMPv3 is OK. It is the source for device info, licences and health.
- **No Sophos Central.** Stay purely local. A Central or "fleet" integration is out of scope for now. It would shift the integration from "HA's own router" to "manage many routers".
- Notify-only for firmware is acceptable. **Limitation:** without Central there is no known local source for the *latest available* firmware. The `update` entity can show the installed version only, unless the XML API or SNMP turns out to expose it. Check the SNMP walk for this.
- Next step: the owner enables SNMPv3 and runs a walk of `.1.3.6.1.4.1.2604.5.1` from the Mac (`/usr/bin/snmpwalk` is present). That confirms the OIDs before any code is written.

### 2026-11-29: SNMP walk results (no code yet)

Walked `.1.3.6.1.4.1.2604.5.1` over v2c on the owner's firewall (SFOS 22.0.1 MR-1, Home Edition virtual appliance). Meanings come from SFOS-FIREWALL-MIB (LibreNMS copy, 2018). Owner-specific values are deliberately not recorded here.

| OID (2604.5.1.) | Object | Use |
|---|---|---|
| 1.1 / 1.2 / 1.3 / 1.4 | DeviceName / DeviceType (model code, e.g. `SFVH_...`) / FWVersion / AppKey (serial) | Hub device: name, model, `sw_version`, `serial_number`. The AppKey is the stable firewall ID for the unique-ID scheme. |
| 1.6 | IPS signature version | diagnostic sensor |
| 2.2 | UpTime (TimeTicks) | uptime / last-boot timestamp sensor |
| 2.4.1 / 2.4.2 | Disk capacity MB / % used | sensors |
| 2.5.1-2.5.4 | Memory MB / %, Swap MB / % | sensors |
| 2.6 | Live (captive portal) users | sensor, optional |
| 3.1-3.21 | Service status (pop3, imap4, smtp, ftp, http, av, as, dns, ha, ips, apache, ntp, tomcat, sslvpn, ipsec, database, network, garner, drouting, sshd, dgd) | Enum: 0 untouched, 1 stopped, 2 initializing, 3 running, 4 exiting, 5 dead, 6 frozen, 7 unregistered. Problem binary sensor; per-service diagnostics disabled by default. |
| 4.1 / 4.4 / 4.5 | HA enabled / own HA state / peer HA state | diagnostics, only when HA is enabled |
| 5.1-5.9 .1/.2 | Licence status / expiry: base FW, network prot., web prot., mail prot., web server prot., sandstorm, enhanced support, enhanced plus, central orchestration | Enum: 0 none, 1 evaluating, 2 notsubscribed, 3 subscribed, 4 expired, 5 deactivated. Expiry is text like "Dec 31 2999" ("fail" when not subscribed). |
| 6.x | IPsec VPN profile table (static config) | ignore. The tunnel table is empty without tunnels. |
| 9.2 | CPU temperature (tenths °C) | not present on a virtual appliance; read if present |

- **CPU load is not in the Sophos MIB.** Try HOST-RESOURCES-MIB `hrProcessorLoad` (`.1.3.6.1.2.1.25.3.3.1.2`) or UCD `ssCpuIdle` (`.1.3.6.1.4.1.2021.11.11.0`).
- **No firmware-available object.** The `update` entity would be installed-version only, so it is dropped. Firmware goes on the device page as `sw_version`.
- **Mac tooling:** `/usr/bin/snmpwalk` (net-snmp 5.6) cannot do SHA-256/512, and the firewall offers only SHA256 or SHA512 for v3. Test v3 with pysnmp instead (the library the integration will use).

### 2026-11-29: SNMP device info, health and licences (uncommitted, awaiting live test)

Owner answers: support v2c and v3, with v3 preferred and the default. CPU load comes from HOST-RESOURCES-MIB `hrProcessorLoad`, which the owner's firewall exposes (4 cores).

Built:
- `snmp.py`: pysnmp client (HA core pins `pysnmp==7.1.27`; manifest requires `pysnmp>=7.1.17,<8`).
  - Several GETs of 54 scalar OIDs, plus a walk of `hrProcessorLoad` (averaged).
  - v3 supports SHA256/512/384/224/SHA/MD5 and AES-128/192/256/DES. v2c uses a community string.
- `snmp_coordinator.py`: polls every 60 s. One shared SnmpEngine, created in the executor. pysnmp is imported only when SNMP is enabled, so the integration still loads without it.
- Options flow (`config_flow.py`): choose SNMP version (v3 default, v2c, Off), then a credentials step. Validates with a real fetch. A change reloads the entry.
- Hub device: `configuration_url`, plus model, `sw_version` (firmware) and `serial_number` (appliance key) from SNMP. These update when they change.
- `system.py` entities (`has_entity_name`, unique ID `<entry_id>_snmp_<key>`, on the hub device):
  - CPU, memory, swap and disk usage. CPU temperature if present. Live users (disabled by default).
  - Last boot (stable timestamp). IPS signature version.
  - License status (enum) per module, plus an expiry date where parseable.
  - "Services" problem binary sensor (on for dead or frozen). A per-service enum sensor for each service, disabled by default.
- `translations/en.json` added. Custom integrations need it; `strings.json` alone is not loaded. Config and service labels may have been raw keys until now.
- Fixed review fault 2: the static path is registered once per HA run, so a reload no longer fails. Removed the leftover debug logging in `sensor.py` setup.
- Tested offline against HA 2026.11.3 in a scratch venv: imports work, 46 entities build, unique IDs are unique, values are correct from the owner's walk data.
- Not done: a firewall update entity (no source for the available version), HA-pair entities, SNMP retry when the first fetch at startup fails (needs a reload).
- Live test (2026-11-29): SNMPv3 (SHA256/AES) works from the options flow. The firewall device shows model, firmware and serial, plus all sensors. A one-off reload failure happened because the old code had already registered the static path.
- The hub device and entry title are now named after the SNMP hostname (`Sophos Firewall (<hostname>)`). Confirmed live. The HA 2026.11 "Hubs" list shows config entries by title, with all of the entry's devices beneath.

### 2026-11-29: ID scheme (uncommitted, awaiting live test)

Owner decisions: entity-ID scheme approved. Firewall-level entity IDs start with the hostname.

- **Unique IDs** are `<entry_id>_<kind>_<slug>`, e.g. `<entry_id>_rule_switch_vlans_to_nas`. They were `sophos_<kind>_<slug>`.
- **Device identifiers** are `<entry_id>` (hub) and `<entry_id>_rule_<name>` etc. They were `<host>...`.
- An IP change no longer orphans devices. A second firewall cannot collide.
- **Migration:** config entry VERSION 2. `async_migrate_entry` rewrites the registry once:
  - Entity unique IDs and device identifiers are rewritten.
  - Entity IDs, history and dashboards are kept.
- **Entry unique_id:** set to the SNMP appliance key once known.
- **Duplicates:** the config flow refuses a second entry for the same host.
- **Hostname prefix:** SNMP entity IDs still starting `sophos_firewall_` are renamed to `<hostname>_...` once. Customised IDs are left alone. New ones get the prefix because the hub device is now named after the hostname.
- Fixed while testing:
  - `async_unload_entry` called `hass.services.remove()` (not allowed in the event loop), so **every reload of this integration failed**. It now uses `async_remove`.
  - The manifest was missing `"dependencies": ["http"]`, which is needed for the card static path.
- **Tests added** (`tests/`, `pytest.ini`, `requirements_test.txt`; uses pytest-homeassistant-custom-component). They cover the v1->v2 migration end to end (IDs, devices, hostname prefix, MAC connections, reload) and the duplicate-host abort. Run with `pytest` in a venv. The harness currently ships HA 2026.10.4.
- Deprecation to handle before HA 2027.8: entity `DeviceInfo(via_device=...)` is deprecated in favour of `via_device_id`.
- Live test (2026-11-29): migration, entity IDs, hostname prefix and reload confirmed on the owner's HA.
