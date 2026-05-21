# Sophos Integration Project Roadmap

## Complete:
* Firewall rules as devices with enable/disable switch
* NAT rules as devices with enable/disable switch
* MAC hosts as devices, with linking to existing HA devices by MAC Address (device registry linking)
* Interfaces with status (and other information as attributes)
* VLANs with status (and other information as attributes)

## To do:
* IP hosts and groups as reference data
* The MAC host → firewall rule membership workflow
* Additional Interface and VLAN info as Entities
* Create MAC Hosts from HA devices

## Phase 2:
*

## Phase 3:
* Source network membership
* custom services
* Network Device: Firewall Rule Membership as list of names, Sophos Name (if different to matched device name), description (if present)
* Firewall Rule: MAC Host Members as list of names
* Interface: Everything
* MAC Host Group: membership as list of MAC addresses, preferably resolved to matched devices. 