# ha-sophos
Home Assistant integration for Sophos Firewall

## On MAC Addresses
This integration works best when combined with integrations that expose MAC addresses for network devices. IP-based integrations like ESPHome will do this for devices that are already managed by Home Assistant. Managed Network integrations like Unifi can also create devices, with MAC addresses for every DHCP client on the network. The more of your network you can see as devices within Home Assistant, the more devices this integration can reference.