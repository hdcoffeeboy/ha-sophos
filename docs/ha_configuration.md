# HA Sophos Configuration

## Commmand Lione Sensor
Queries the current status of a firewall rule directly from Sophos.

```yaml
command_line:
  - sensor:
      name: "Sophos Rule - VLANs to NAS"
      unique_id: sophos_rule_vlans_to_nas
      command: >
        python3 /config/python_scripts/sophos_set_rule_status.py
        --rule VLANs_to_NAS --status query
      value_template: "{{ 'on' if value == 'on' else 'off' }}"
      scan_interval: 60
```
## Shell Command

```yaml
shell_command:
# add a named host to a rule's SOURCE list
  sophos_add_network: >
    python3 /config/python_scripts/sophos_modify_network.py
    --rule "{{ rule }}" --network "{{ network }}" --action add

# remove a named host from a rule's SOURCE list
  sophos_remove_network: >
    python3 /config/python_scripts/sophos_modify_network.py
    --rule "{{ rule }}" --network "{{ network }}" --action remove

# enable or disable a firewall or NAT rule
  sophos_set_rule:
    python3 /config/python_scripts/sophos_set_rule_status.py
    --rule "{{ rule }}" --type "{{ type | default('FirewallRule') }}" --status "{{ status }}"
```
## Script

```yaml
script:
  sophos_set_rule:
    alias: "Sophos Set Rule Status"
    fields:
      rule:
        description: "Rule name slug (used to build rest_command name)"
        example: "vlans_to_nas"
      status:
        description: "enable or disable"
        example: "enable"
      entity_id:
        description: "Sensor entity to refresh after change"
        example: "sensor.sophos_rule_vlans_to_nas"
    sequence:
      - action: shell_command.sophos_set_rule
        data:
          rule: "{{ rule }}"
          type: "{{ type | default('FirewallRule') }}"
          status: "{{ status }}"
      - delay: "00:00:02"
      - action: homeassistant.update_entity
        target:
          entity_id: "{{ entity_id }}"
```
## Template Switch

```yaml
template:
- switch:
  - name: VLANs to NAS
    default_entity_id: switch.sophos_vlans_to_nas
    unique_id: sophos_vlans_to_nas
    state: "{{ states('sensor.sophos_rule_vlans_to_nas') == 'on' }}"
    turn_on:
    - action: script.sophos_set_rule
      data:
        rule: VLANs_to_NAS
        type: FirewallRule
        status: enable
        entity_id: sensor.sophos_rule_vlans_to_nas
    turn_off:
    - action: script.sophos_set_rule
      data:
        rule: VLANs_to_NAS
        type: FirewallRule
        status: disable
        entity_id: sensor.sophos_rule_vlans_to_nas
```