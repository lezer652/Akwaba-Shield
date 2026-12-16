"""Non-blocking Elasticsearch exporter for Akwaba Shield telemetry."""
from __future__ import annotations

import json
import urllib.parse
import time
from datetime import datetime
from typing import Any

import requests
import urllib3

from config.logging import logger
from config.settings import (
    ELASTIC_ENABLED,
    ELASTIC_INDEX_PREFIX,
    ELASTIC_PASSWORD,
    ELASTIC_URL,
    ELASTIC_USERNAME,
    ELASTIC_VERIFY_TLS,
    KIBANA_URL,
)

if not ELASTIC_VERIFY_TLS:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ElasticExporter:
    """Small HTTP client that keeps Elastic optional for the dashboard."""

    def __init__(self) -> None:
        self.enabled = bool(ELASTIC_ENABLED)
        self.url = (ELASTIC_URL or "").rstrip("/")
        self.username = ELASTIC_USERNAME
        self.password = ELASTIC_PASSWORD
        self.verify_tls = bool(ELASTIC_VERIFY_TLS)
        self.index_prefix = (ELASTIC_INDEX_PREFIX or "akwaba").strip("-") or "akwaba"
        self.kibana_url = (KIBANA_URL or "").rstrip("/")
        self.timeout = 3
        self.last_export_at: str | None = None
        self.last_error = ""
        self.export_count = 0

    @property
    def configured(self) -> bool:
        return bool(self.enabled and self.url and self.username and self.password)

    def _auth(self) -> tuple[str, str] | None:
        return (self.username, self.password) if self.username and self.password else None

    def _index(self, kind: str, timestamp: str | None = None) -> str:
        day = self._day(timestamp)
        return f"{self.index_prefix}-{kind}-{day}"

    @staticmethod
    def _day(timestamp: str | None = None) -> str:
        if timestamp:
            try:
                cleaned = timestamp.replace("Z", "+00:00")
                return datetime.fromisoformat(cleaned).strftime("%Y.%m.%d")
            except (TypeError, ValueError):
                pass
        return datetime.utcnow().strftime("%Y.%m.%d")

    @staticmethod
    def _json_safe(value: Any) -> Any:
        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, dict):
            return {str(k): ElasticExporter._json_safe(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [ElasticExporter._json_safe(v) for v in value]
        return value

    def status(self) -> dict:
        if not self.enabled:
            return {
                "name": "Elasticsearch",
                "status": "disabled",
                "connected": False,
                "url": self.url,
                "kibana_url": self.kibana_url,
                "index_prefix": self.index_prefix,
                "last_export_at": self.last_export_at,
                "last_error": "ELASTIC_ENABLED is not set",
            }
        if not self.configured:
            return {
                "name": "Elasticsearch",
                "status": "not_configured",
                "connected": False,
                "url": self.url,
                "kibana_url": self.kibana_url,
                "index_prefix": self.index_prefix,
                "last_export_at": self.last_export_at,
                "last_error": "ELASTIC_URL, ELASTIC_USERNAME or ELASTIC_PASSWORD missing",
            }
        started = time.perf_counter()
        try:
            response = requests.get(self.url, auth=self._auth(), verify=self.verify_tls, timeout=self.timeout)
            latency_ms = int((time.perf_counter() - started) * 1000)
            if response.ok:
                data = response.json()
                self.last_error = ""
                return {
                    "name": "Elasticsearch",
                    "status": "connected",
                    "connected": True,
                    "url": self.url,
                    "kibana_url": self.kibana_url,
                    "index_prefix": self.index_prefix,
                    "version": data.get("version", {}).get("number"),
                    "cluster_name": data.get("cluster_name"),
                    "latency_ms": latency_ms,
                    "last_export_at": self.last_export_at,
                    "export_count": self.export_count,
                    "last_error": "",
                }
            self.last_error = f"HTTP {response.status_code}"
            return {
                "name": "Elasticsearch",
                "status": "error",
                "connected": False,
                "url": self.url,
                "kibana_url": self.kibana_url,
                "index_prefix": self.index_prefix,
                "latency_ms": latency_ms,
                "last_export_at": self.last_export_at,
                "export_count": self.export_count,
                "last_error": self.last_error,
            }
        except Exception as exc:
            self.last_error = str(exc)
            return {
                "name": "Elasticsearch",
                "status": "disconnected",
                "connected": False,
                "url": self.url,
                "kibana_url": self.kibana_url,
                "index_prefix": self.index_prefix,
                "latency_ms": None,
                "last_export_at": self.last_export_at,
                "export_count": self.export_count,
                "last_error": self.last_error,
            }

    def export_document(self, kind: str, document: dict, document_id: str | None = None) -> bool:
        if not self.configured:
            return False
        payload = self._json_safe(document)
        payload.setdefault("@timestamp", payload.get("timestamp") or datetime.utcnow().isoformat())
        payload.setdefault("event", {})
        if isinstance(payload["event"], dict):
            payload["event"].setdefault("dataset", f"akwaba.{kind}")
            payload["event"].setdefault("module", "akwaba_shield")
        index = self._index(kind, payload.get("@timestamp"))
        endpoint = f"{self.url}/{index}/_doc/{document_id}" if document_id else f"{self.url}/{index}/_doc"
        try:
            response = requests.put(endpoint, json=payload, auth=self._auth(), verify=self.verify_tls, timeout=self.timeout)
            if response.status_code not in {200, 201}:
                self.last_error = f"HTTP {response.status_code}: {response.text[:300]}"
                logger.warning("Elastic export failed kind=%s index=%s error=%s", kind, index, self.last_error)
                return False
            self.last_export_at = datetime.utcnow().isoformat()
            self.last_error = ""
            self.export_count += 1
            return True
        except Exception as exc:
            self.last_error = str(exc)
            logger.warning("Elastic export error kind=%s error=%s", kind, exc)
            return False

    def export_alert(self, alert: dict) -> bool:
        analysis = alert.get("analysis") or {}
        decide = analysis.get("decide") if isinstance(analysis, dict) else {}
        playbook = analysis.get("playbook") if isinstance(analysis, dict) else {}
        document = {
            **alert,
            "@timestamp": alert.get("last_seen") or alert.get("timestamp"),
            "event": {"kind": "alert", "category": "intrusion_detection", "dataset": "akwaba.alerts"},
            "ooda": {
                "observation": analysis.get("observe") if isinstance(analysis, dict) else None,
                "orientation": analysis.get("orient") if isinstance(analysis, dict) else None,
                "decision": decide if isinstance(decide, dict) else {},
                "playbook": playbook if isinstance(playbook, dict) else {},
            },
        }
        return self.export_document("alerts", document, f"alert-{alert.get('id')}")

    def export_incident(self, incident: dict) -> bool:
        document = {
            **incident,
            "@timestamp": incident.get("opened_at"),
            "event": {"kind": "case", "category": "incident", "dataset": "akwaba.incidents"},
        }
        return self.export_document("incidents", document, f"incident-{incident.get('id')}")

    def export_isolation(self, event: dict) -> bool:
        document = {
            **event,
            "@timestamp": event.get("created_at"),
            "event": {"kind": "state", "category": "network", "dataset": "akwaba.isolations"},
        }
        return self.export_document("isolations", document, f"isolation-{event.get('id')}")

    def list_indices(self) -> list[dict]:
        if not self.configured:
            return []
        try:
            response = requests.get(
                f"{self.url}/_cat/indices/{self.index_prefix}-*",
                params={"format": "json", "bytes": "kb"},
                auth=self._auth(),
                verify=self.verify_tls,
                timeout=self.timeout,
            )
            if not response.ok:
                self.last_error = f"HTTP {response.status_code}: {response.text[:300]}"
                return []
            return response.json()
        except Exception as exc:
            self.last_error = str(exc)
            return []

    def discover_url(self, index_pattern: str = "alerts", query: str = "", time_field: str = "@timestamp") -> str:
        if not self.kibana_url:
            return ""
        pattern = f"{self.index_prefix}-{index_pattern}-*"
        kuery = query or ""
        state = (
            f"(columns:!('@timestamp','source_ip','dest_ip','alert','gravity','priority_score','isolated'),"
            f"filters:!(),index:'{pattern}',interval:auto,query:(language:kuery,query:'{kuery}'),sort:!('{time_field}',desc))"
        )
        return f"{self.kibana_url}/app/discover#/?_a={urllib.parse.quote(state, safe='')}"

    def search(self, index_pattern: str, body: dict) -> dict:
        if not self.configured:
            return {}
        try:
            response = requests.post(
                f"{self.url}/{self.index_prefix}-{index_pattern}-*/_search",
                json=body,
                auth=self._auth(),
                verify=self.verify_tls,
                timeout=self.timeout,
            )
            if not response.ok:
                self.last_error = f"HTTP {response.status_code}: {response.text[:300]}"
                logger.warning("Elastic search failed index=%s error=%s", index_pattern, self.last_error)
                return {}
            self.last_error = ""
            return response.json()
        except Exception as exc:
            self.last_error = str(exc)
            logger.warning("Elastic search error index=%s error=%s", index_pattern, exc)
            return {}

