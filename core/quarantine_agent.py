"""Safe, auditable pfSense quarantine adapter."""
import ipaddress
import time
from datetime import datetime, timezone

import urllib3

from config.logging import logger
from config.settings import (
    PFSENSE_API_KEY, PFSENSE_API_SECRET, PFSENSE_HOST, QUARANTINE_ALLOWED_CIDRS,
    QUARANTINE_ENABLED, QUARANTINE_PROTECTED_IPS, QUARANTINE_SIMULATION,
)

try:
    from PfsenseFauxapi import PfsenseFauxapi
except ImportError:  # keeps dashboard usable until the optional connector is installed
    PfsenseFauxapi = None

urllib3.disable_warnings()


class QuarantineAgent:
    def __init__(self):
        self.simulation_mode = QUARANTINE_SIMULATION
        self._client = None
        self._simulated_isolated: set[str] = set()

    def _validate_target(self, ip: str) -> tuple[bool, str]:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False, "invalid_ip"
        if ip in QUARANTINE_PROTECTED_IPS:
            return False, "protected_ip"
        if not QUARANTINE_ALLOWED_CIDRS:
            return False, "no_authorized_lan_configured"
        try:
            allowed = any(address in ipaddress.ip_network(cidr, strict=False) for cidr in QUARANTINE_ALLOWED_CIDRS)
        except ValueError:
            logger.error("Invalid QUARANTINE_ALLOWED_CIDRS configuration")
            return False, "invalid_allowed_lan_configuration"
        return (True, "ok") if allowed else (False, "outside_authorized_lan")

    def _get_client(self):
        if self._client is None:
            if not (PfsenseFauxapi and PFSENSE_HOST and PFSENSE_API_KEY and PFSENSE_API_SECRET):
                raise RuntimeError("pfSense FauxAPI connector is not configured")
            self._client = PfsenseFauxapi(PFSENSE_HOST, PFSENSE_API_KEY, PFSENSE_API_SECRET, use_verified_https=False)
        return self._client

    def _is_quarantine_rule(self, rule: dict, ip: str | None = None) -> bool:
        source_ip = rule.get("source", {}).get("address")
        is_rssi_rule = "RSSI-ISOLATION" in rule.get("descr", "")
        return bool(is_rssi_rule and source_ip and (ip is None or source_ip == ip))

    def _get_rules(self) -> list[dict]:
        config = self._get_client().config_get()
        rules = config.get("filter", {}).get("rule", [])
        return rules if isinstance(rules, list) else []

    def isolate(self, ip: str, reason: str = "") -> dict:
        valid, validation = self._validate_target(ip)
        if not valid:
            logger.warning("Quarantine refused ip=%s reason=%s", ip, validation)
            return {"status": "refused", "ip": ip, "reason": validation}
        if not QUARANTINE_ENABLED:
            logger.info("Quarantine disabled ip=%s", ip)
            return {"status": "disabled", "ip": ip, "reason": "QUARANTINE_ENABLED is not set"}
        if self.simulation_mode:
            self._simulated_isolated.add(ip)
            logger.warning("SIMULATED isolation ip=%s reason=%s", ip, reason[:200])
            return {"status": "simulated", "ip": ip, "timestamp": datetime.now(timezone.utc).isoformat(), "reason": reason}
        try:
            client = self._get_client()
            rules = self._get_rules()
            if any(self._is_quarantine_rule(rule, ip) for rule in rules):
                return {"status": "already_isolated", "ip": ip}
            clean_reason = " ".join((reason or "Manual isolation").split())[:80]
            rule = {
                "type": "block", "interface": "lan", "ipprotocol": "inet", "protocol": "any",
                "tracker": str(int(time.time() * 1000)), "source": {"address": ip}, "destination": {"any": ""},
                "descr": f"RSSI-ISOLATION: {clean_reason}",
            }
            rules.insert(0, rule)
            client.config_patch({"filter": {"rule": rules}})
            client.send_event("filter reload")
            logger.warning("Isolation applied ip=%s", ip)
            return {"status": "isolated", "ip": ip, "timestamp": datetime.now(timezone.utc).isoformat(), "method": "fauxapi_firewall_rule"}
        except Exception as exc:
            self._client = None
            logger.exception("Quarantine connector failure for ip=%s", ip)
            return {"status": "error", "ip": ip, "message": str(exc)}

    def release(self, ip: str) -> dict:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"status": "refused", "ip": ip, "reason": "invalid_ip"}
        if self.simulation_mode:
            self._simulated_isolated.discard(ip)
            logger.warning("SIMULATED release ip=%s", ip)
            return {"status": "simulated", "ip": ip, "action": "released"}
        if not QUARANTINE_ENABLED:
            return {"status": "disabled", "ip": ip}
        try:
            client = self._get_client()
            rules = self._get_rules()
            new_rules = [r for r in rules if not self._is_quarantine_rule(r, ip)]
            if len(new_rules) == len(rules):
                return {"status": "not_found", "ip": ip}
            client.config_patch({"filter": {"rule": new_rules}})
            client.send_event("filter reload")
            logger.warning("Isolation released ip=%s", ip)
            return {"status": "released", "ip": ip}
        except Exception as exc:
            self._client = None
            logger.exception("Release connector failure for ip=%s", ip)
            return {"status": "error", "ip": ip, "message": str(exc)}

    def list_isolated(self) -> list[str]:
        if self.simulation_mode:
            return sorted(self._simulated_isolated)
        try:
            rules = self._get_rules()
            return sorted(rule["source"]["address"] for rule in rules if self._is_quarantine_rule(rule))
        except Exception:
            logger.exception("Cannot list isolated machines")
            return []
    def list_isolated_details(self) -> list[dict]:
        if self.simulation_mode:
            return [{"ip": ip, "interface": "simulation", "description": "SIMULATED", "tracker": ""} for ip in sorted(self._simulated_isolated)]
        try:
            details = []
            for rule in self._get_rules():
                if not self._is_quarantine_rule(rule):
                    continue
                details.append({
                    "ip": rule.get("source", {}).get("address", ""),
                    "interface": rule.get("interface", "lan"),
                    "description": rule.get("descr", ""),
                    "tracker": rule.get("tracker", ""),
                })
            return sorted(details, key=lambda item: item["ip"])
        except Exception:
            logger.exception("Cannot list isolated machine details")
            return []

    def status(self, active_ips: list[str] | None = None) -> dict:
        configured = bool(PfsenseFauxapi and PFSENSE_HOST and PFSENSE_API_KEY and PFSENSE_API_SECRET)
        active = active_ips if active_ips is not None else self.list_isolated() if (self.simulation_mode or configured) else []
        return {
            "enabled": bool(QUARANTINE_ENABLED),
            "simulation": bool(self.simulation_mode),
            "configured": configured,
            "host": PFSENSE_HOST,
            "allowed_cidrs": QUARANTINE_ALLOWED_CIDRS,
            "protected_ips": sorted(QUARANTINE_PROTECTED_IPS),
            "active_count": len(active),
        }


