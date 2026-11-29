"""Safe-write behaviour of api.py against a simulated firewall."""
import copy
import socket
import xml.etree.ElementTree as ET

import pytest

from custom_components.sophos import api

RULE = """<FirewallRule transactionid=""><Name>A &amp; B</Name><Description/><Status>Enable</Status>
<Position>After</Position><After><Name>Prev</Name></After><PolicyType>Network</PolicyType>
<NetworkPolicy><Action>Accept</Action><SourceZones><Zone>LAN</Zone></SourceZones>
<SourceNetworks><Network>H1</Network><Network>H2</Network></SourceNetworks>
<Services><Service>HTTP</Service></Services></NetworkPolicy></FirewallRule>"""
CREDS = ("h", "u", "p&<w", 4444)


class FakeFirewall:
    """Minimal XML API: Get (optionally filtered by Name) and Set."""

    def __init__(self):
        any_rule = RULE.replace(
            "<SourceNetworks><Network>H1</Network><Network>H2</Network></SourceNetworks>", ""
        ).replace("A &amp; B", "AnyRule")
        one = RULE.replace("<Network>H2</Network>", "").replace("A &amp; B", "OneRule")
        nopos = RULE.replace(
            "<Position>After</Position><After><Name>Prev</Name></After>", ""
        ).replace("A &amp; B", "NoPos")
        self.db = {e.findtext("Name"): e for e in map(ET.fromstring, [RULE, any_rule, one, nopos])}
        self.sent: list[str] = []
        self.move_on_set = False
        self.set_mode = "ok"  # ok | timeout_applied | timeout_lost

    def __call__(self, host, port, payload, timeout=30):
        self.sent.append(payload)
        req = ET.fromstring(payload)  # payload must be well-formed XML
        resp = ET.fromstring("<Response><Login><status>Authentication Successful</status></Login></Response>")
        if req.find("Get") is not None:
            item = req.find("Get")[0]
            name = item.findtext("Filter/key")
            hits = [e for n, e in self.db.items() if name is None or n == name]
            if not hits:
                resp.append(ET.fromstring(f"<{item.tag}><Status>No. of records Zero.</Status></{item.tag}>"))
            for e in hits:
                resp.append(copy.deepcopy(e))
            return resp
        if self.set_mode == "timeout_lost":
            raise socket.timeout("timed out")
        el = copy.deepcopy(req.find("Set")[0])
        if self.move_on_set:
            el.find("Position").text = "Bottom"
        self.db[el.findtext("Name")] = el
        if self.set_mode == "timeout_applied":
            raise socket.timeout("The read operation timed out")
        resp.append(ET.fromstring(f'<{el.tag}><Status code="200">Configuration applied successfully.</Status></{el.tag}>'))
        return resp


@pytest.fixture
def fw(monkeypatch):
    fake = FakeFirewall()
    monkeypatch.setattr(api, "sophos_request", fake)
    monkeypatch.setattr(api, "VERIFY_DELAY", 0)
    return fake


def test_status_toggle_changes_only_status(fw):
    before = api._leaves(fw.db["A & B"])
    assert api.set_rule_status(*CREDS, "FirewallRule", "A & B", "Disable") == "Disable"
    after = api._leaves(fw.db["A & B"])
    assert set((before - after) + (after - before)) == {
        ("FirewallRule/Status", "Enable"), ("FirewallRule/Status", "Disable")
    }


def test_credentials_escaped(fw):
    api.get_entities(*CREDS, "FirewallRule")
    assert "p&amp;&lt;w" in fw.sent[0]


def test_add_remove_source_network(fw):
    assert api.modify_firewall_rule_source_networks(*CREDS, "A & B", add="H3") == ["H1", "H2", "H3"]
    assert api.modify_firewall_rule_source_networks(*CREDS, "A & B", add="H3") is None
    assert api.modify_firewall_rule_source_networks(*CREDS, "A & B", remove="H1") == ["H2", "H3"]
    assert fw.db["A & B"].findtext("NetworkPolicy/Services/Service") == "HTTP"


@pytest.mark.parametrize("call, message", [
    (lambda: api.modify_firewall_rule_source_networks(*CREDS, "AnyRule", add="H9"), "are 'Any'"),
    (lambda: api.modify_firewall_rule_source_networks(*CREDS, "OneRule", remove="H1"), "last source network"),
    (lambda: api.set_rule_status(*CREDS, "FirewallRule", "NoPos", "Disable"), "no <Position>"),
    (lambda: api.set_rule_status(*CREDS, "FirewallRule", "Missing", "Disable"), "not found"),
])
def test_refusals(fw, call, message):
    with pytest.raises(api.SophosError, match=message):
        call()


def test_position_change_detected(fw):
    fw.move_on_set = True
    with pytest.raises(api.SophosError, match="position changed"):
        api.set_rule_status(*CREDS, "FirewallRule", "A & B", "Disable")


def test_timed_out_set_that_applied_succeeds(fw):
    fw.set_mode = "timeout_applied"
    assert api.set_rule_status(*CREDS, "FirewallRule", "A & B", "Disable") == "Disable"


def test_timed_out_set_that_did_not_apply_raises(fw):
    fw.set_mode = "timeout_lost"
    with pytest.raises(api.SophosError, match="not visible"):
        api.set_rule_status(*CREDS, "FirewallRule", "A & B", "Disable")
