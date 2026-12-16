import json
import time
from datetime import datetime

import paramiko

from config.settings import (
    SURICATA_EVE_PATH,
    SURICATA_HOST,
    SURICATA_PASS,
    SURICATA_PORT,
    SSH_RETRY_SECONDS,
    COLLECTOR_SIMULATION,
    SURICATA_USER,
)
from core.decision_engine import DecisionEngine
from config.logging import logger
from database.db import db, commit_with_retry
from database.models import CollectorState


class AlertCollector:
    def __init__(self):
        self.decision_engine = DecisionEngine()
        self.simulation_mode = COLLECTOR_SIMULATION
        self._ssh_client = None
        self.source_name = "suricata_eve"
        self._next_ssh_retry_at = 0.0
        self._ssh_retry_seconds = SSH_RETRY_SECONDS
        self.last_read_at = None
        self.last_error = ""
        self.last_alert_count = 0
        self.last_bytes_read = 0

    def _connect_ssh(self):
        """Connect once, then back off after a failure instead of hammering SSH."""
        now = time.monotonic()
        if now < self._next_ssh_retry_at:
            return False
        if not all((SURICATA_HOST, SURICATA_USER, SURICATA_PASS)):
            logger.warning("Suricata SSH is not configured; collector paused. Set SURICATA_HOST, SURICATA_USER and SURICATA_PASS in .env.")
            self._next_ssh_retry_at = now + self._ssh_retry_seconds
            return False
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            logger.info("SSH connection attempt host=%s port=%s", SURICATA_HOST, SURICATA_PORT)
            client.connect(
                hostname=SURICATA_HOST, port=SURICATA_PORT, username=SURICATA_USER, password=SURICATA_PASS,
                timeout=12, banner_timeout=12, auth_timeout=12, allow_agent=False, look_for_keys=False,
            )
            client.get_transport().set_keepalive(30)
            self._ssh_client = client
            self._next_ssh_retry_at = 0.0
            logger.info("SSH connected host=%s port=%s", SURICATA_HOST, SURICATA_PORT)
            return True
        except paramiko.AuthenticationException:
            logger.warning("SSH authentication failed for host=%s; retry in %ss", SURICATA_HOST, self._ssh_retry_seconds)
        except (paramiko.SSHException, OSError) as exc:
            logger.warning("SSH unavailable host=%s port=%s: %s; retry in %ss", SURICATA_HOST, SURICATA_PORT, exc, self._ssh_retry_seconds)
        except Exception as exc:
            logger.error("Unexpected SSH connector error host=%s: %s", SURICATA_HOST, exc)
        self._ssh_client = None
        self._next_ssh_retry_at = now + self._ssh_retry_seconds
        return False
    def _ensure_ssh(self):
        if self._ssh_client is None:
            return self._connect_ssh()
        try:
            self._ssh_client.exec_command("echo test", timeout=5)
            return True
        except Exception:
            self._ssh_client = None
            return self._connect_ssh()

    def read_eve_ssh(self) -> list:
        """Lecture incrementale du fichier eve.json via SFTP."""
        if self.simulation_mode:
            print("   [SIMULATION] Mode simulation active - pas de connexion SSH")
            return []

        alerts = []
        try:
            if not self._ensure_ssh():
                return []

            sftp = self._ssh_client.open_sftp()
            stat = sftp.stat(SURICATA_EVE_PATH)
            file_size = int(stat.st_size)
            file_mtime = datetime.utcfromtimestamp(int(stat.st_mtime))

            state = self._get_or_init_state(file_size, file_mtime)
            if state.offset > file_size:
                logger.warning("EVE rotation/truncation detected; resetting offset")
                state.offset = 0

            if state.offset == file_size:
                self._save_state(state, file_size, file_mtime, state.offset)
                sftp.close()
                return []

            start_offset = state.offset
            remote_file = sftp.open(SURICATA_EVE_PATH, "rb")
            remote_file.seek(start_offset)
            content_bytes = remote_file.read()
            remote_file.close()
            sftp.close()

            complete_bytes, next_offset = self._complete_lines_only(content_bytes, start_offset)
            if not complete_bytes.strip():
                self._save_state(state, file_size, file_mtime, next_offset)
                return []

            print(
                f"   [EVE] Lecture incrementale : {len(complete_bytes)} bytes "
                f"depuis offset {start_offset}"
            )

            last_event_timestamp = None
            for raw_line in complete_bytes.splitlines():
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if event.get("event_type") == "alert":
                    alerts.append(self._parse_eve_alert(event))
                    last_event_timestamp = event.get("timestamp") or last_event_timestamp

            self._save_state(
                state,
                file_size,
                file_mtime,
                next_offset,
                last_event_timestamp=last_event_timestamp,
            )

            logger.info("EVE processed alerts=%d", len(alerts))

        except Exception as e:
            logger.exception("EVE collection error")
            db.session.rollback()
            self._ssh_client = None

        return alerts

    def _get_or_init_state(self, file_size: int, file_mtime: datetime) -> CollectorState:
        state = CollectorState.query.filter_by(source_name=self.source_name).first()
        if state:
            return state

        state = CollectorState(
            source_name=self.source_name,
            eve_path=SURICATA_EVE_PATH,
            offset=file_size,
            file_size=file_size,
            file_mtime=file_mtime,
        )
        db.session.add(state)
        commit_with_retry()
        print(f"   [EVE] Curseur initialise a la fin du fichier : offset {file_size}")
        return state

    def _save_state(
        self,
        state: CollectorState,
        file_size: int,
        file_mtime: datetime,
        offset: int,
        last_event_timestamp: str | None = None,
    ) -> None:
        state.eve_path = SURICATA_EVE_PATH
        state.offset = offset
        state.file_size = file_size
        state.file_mtime = file_mtime
        if last_event_timestamp:
            state.last_event_timestamp = last_event_timestamp
        commit_with_retry()

    def _complete_lines_only(self, content: bytes, start_offset: int) -> tuple[bytes, int]:
        if not content:
            return b"", start_offset

        if content.endswith(b"\n"):
            return content, start_offset + len(content)

        last_newline = content.rfind(b"\n")
        if last_newline == -1:
            return b"", start_offset

        complete = content[: last_newline + 1]
        return complete, start_offset + len(complete)

    def _parse_eve_alert(self, event: dict) -> dict:
        alert_info = event.get("alert", {})
        return {
            "id": int(time.time()),
            "timestamp": event.get("timestamp", datetime.now().isoformat()),
            "source_ip": event.get("src_ip", "0.0.0.0"),
            "dest_ip": event.get("dest_ip", "0.0.0.0"),
            "alert": alert_info.get("signature", "Unknown alert"),
            "signature_id": str(alert_info.get("signature_id", "")),
            "flow_id": str(event.get("flow_id", "")),
            "severity": self._map_severity(alert_info.get("severity", 3)),
            "machine_name": event.get("src_ip", "Unknown"),
            "ip": event.get("src_ip", "0.0.0.0"),
            "category": alert_info.get("category", ""),
            "proto": event.get("proto", ""),
        }

    def _map_severity(self, level: int) -> str:
        return {1: "critical", 2: "high", 3: "medium"}.get(level, "low")

    SAMPLE_ALERTS = [
        {
            "alert": "ET TROJAN Possible Win32/Upatre CnC Beacon",
            "severity": "high",
            "machine_name": "POSTE-COMPTA-03",
            "source_ip": "192.0.2.45",
        },
        {
            "alert": "ET MALWARE Ransomware Detected - File Encryption Activity",
            "severity": "critical",
            "machine_name": "SERVEUR-FICHIERS",
            "source_ip": "192.0.2.100",
        },
        {
            "alert": "ET SCAN Nmap Scripting Engine User-Agent Detected",
            "severity": "medium",
            "machine_name": "POSTE-DIRECTION-01",
            "source_ip": "192.0.2.12",
        },
        {
            "alert": "ET POLICY RDP Session from External IP",
            "severity": "medium",
            "machine_name": "POSTE-RH-02",
            "source_ip": "192.0.2.77",
        },
        {
            "alert": "ET DNS Query to Suspicious Domain (DGA Pattern)",
            "severity": "high",
            "machine_name": "POSTE-COMPTA-01",
            "source_ip": "192.0.2.33",
        },
    ]

    def simulate_alert(self):
        import random

        sample = random.choice(self.SAMPLE_ALERTS)
        return {
            "id": int(time.time()),
            "timestamp": datetime.now().isoformat(),
            "source_ip": sample["source_ip"],
            "alert": sample["alert"],
            "severity": sample["severity"],
            "machine_name": sample["machine_name"],
            "ip": sample["source_ip"],
        }

    def process_new_alerts(self) -> list:
        if self.simulation_mode:
            raw_alerts = []
        else:
            raw_alerts = self.read_eve_ssh()

        processed = []
        for alert in raw_alerts:
            print(f"\n[ALERTE] {alert['alert']}")
            result = self.decision_engine.process_alert(alert)
            alert.update(
                {
                    "gravity": result.get("gravity", "Moyen"),
                    "should_isolate": result.get("should_isolate", False),
                    "analysis": result.get("analysis", {}),
                }
            )
            print(f"   Gravite : {alert['gravity']} | Isolation : {alert['should_isolate']}")
            processed.append(alert)
        return processed
    def status(self) -> dict:
        transport = self._ssh_client.get_transport() if self._ssh_client else None
        connected = bool(transport and transport.is_active())
        retry_in = max(0, int(self._next_ssh_retry_at - time.monotonic())) if self._next_ssh_retry_at else 0
        state = None
        try:
            state = CollectorState.query.filter_by(source_name=self.source_name).first()
        except Exception:
            state = None
        return {
            "name": "Suricata EVE SSH",
            "status": "simulation" if self.simulation_mode else "connected" if connected else "retry_wait" if retry_in else "disconnected",
            "connected": connected,
            "simulation": self.simulation_mode,
            "host": SURICATA_HOST,
            "port": SURICATA_PORT,
            "eve_path": SURICATA_EVE_PATH,
            "retry_in_seconds": retry_in,
            "last_error": self.last_error,
            "last_read_at": self.last_read_at.isoformat() if self.last_read_at else None,
            "last_alert_count": self.last_alert_count,
            "last_bytes_read": self.last_bytes_read,
            "offset": state.offset if state else None,
            "file_size": state.file_size if state else None,
            "file_mtime": state.file_mtime.isoformat() if state and state.file_mtime else None,
            "last_event_timestamp": state.last_event_timestamp if state else None,
            "state_updated_at": state.updated_at.isoformat() if state and state.updated_at else None,
        }


