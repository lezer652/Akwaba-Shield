import hashlib

import core.quarantine_agent as quarantine_module
import core.alert_collector as collector_module
from core.alert_collector import AlertCollector
from core.decision_engine import DecisionEngine
from core.quarantine_agent import QuarantineAgent
from dashboard.app import build_alert_hash


def test_eve_parser_includes_deduplication_fields():
    collector = AlertCollector()
    parsed = collector._parse_eve_alert({"event_type":"alert", "flow_id": 12, "src_ip":"192.168.10.12", "dest_ip":"192.168.10.20", "alert":{"signature":"Test", "signature_id": 2001, "severity":2}})
    assert parsed["signature_id"] == "2001"
    assert parsed["flow_id"] == "12"
    assert parsed["source_ip"] == "192.168.10.12"


def test_incomplete_eve_line_does_not_advance_offset():
    collector = AlertCollector()
    assert collector._complete_lines_only(b'{"partial"', 42) == (b"", 42)
    complete, offset = collector._complete_lines_only(b'{"one":1}\n{"two":', 0)
    assert complete == b'{"one":1}\n'
    assert offset == len(complete)


def test_alert_hash_contains_network_identity_and_time():
    base = {"timestamp":"2026-01-01T00:00:00", "source_ip":"10.0.0.1", "dest_ip":"10.0.0.2", "signature_id":"1", "flow_id":"2", "alert":"x"}
    changed = dict(base, flow_id="3")
    assert build_alert_hash(base) != build_alert_hash(changed)
    assert len(build_alert_hash(base)) == 64


def test_quarantine_refuses_protected_and_outside_lan(monkeypatch):
    monkeypatch.setattr(quarantine_module, "QUARANTINE_ENABLED", True)
    monkeypatch.setattr(quarantine_module, "QUARANTINE_SIMULATION", True)
    monkeypatch.setattr(quarantine_module, "QUARANTINE_ALLOWED_CIDRS", ["192.168.10.0/24"])
    monkeypatch.setattr(quarantine_module, "QUARANTINE_PROTECTED_IPS", {"192.168.10.1"})
    agent = QuarantineAgent()
    assert agent.isolate("192.168.10.1")["status"] == "refused"
    assert agent.isolate("8.8.8.8")["reason"] == "outside_authorized_lan"
    assert agent.isolate("192.168.10.20")["status"] == "simulated"
    assert "192.168.10.20" in agent.list_isolated()


def test_business_priority_raises_critical_assets(monkeypatch):
    engine = DecisionEngine()
    monkeypatch.setattr("core.decision_engine.BUSINESS_CRITICAL_ASSETS", {"SERVEUR-FICHIERS"})
    score, impact = engine._business_priority({"machine_name":"SERVEUR-FICHIERS"}, 75)
    assert score == 100
    assert impact == "critical_asset"


def test_empty_ssh_configuration_pauses_without_connecting(monkeypatch):
    monkeypatch.setattr(collector_module, "SURICATA_HOST", "")
    monkeypatch.setattr(collector_module, "SURICATA_USER", "")
    monkeypatch.setattr(collector_module, "SURICATA_PASS", "")
    collector = AlertCollector()
    assert collector._connect_ssh() is False
    retry_at = collector._next_ssh_retry_at
    assert retry_at > 0
    # The following cycle remains quiet and does not create a Paramiko client.
    assert collector._connect_ssh() is False
    assert collector._next_ssh_retry_at == retry_at
