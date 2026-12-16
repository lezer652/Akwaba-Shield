"""Configuration centralisée, exclusivement pilotée par l'environnement."""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(int(default))).strip().lower() in {"1", "true", "yes", "on"}


def env_list(name: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, "").split(",") if item.strip()]


SURICATA_HOST = os.getenv("SURICATA_HOST", "")
SURICATA_USER = os.getenv("SURICATA_USER", "")
SURICATA_PASS = os.getenv("SURICATA_PASS", "")
SURICATA_EVE_PATH = os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json")
SURICATA_PORT = int(os.getenv("SURICATA_PORT", "22"))
SSH_RETRY_SECONDS = int(os.getenv("SSH_RETRY_SECONDS", "60"))
COLLECTOR_SIMULATION = env_bool("COLLECTOR_SIMULATION", False)

PFSENSE_HOST = os.getenv("PFSENSE_HOST", "")
PFSENSE_API_KEY = os.getenv("PFSENSE_API_KEY", "")
PFSENSE_API_SECRET = os.getenv("PFSENSE_API_SECRET", "")

# Quarantine is opt-in; real firewall changes require both flags below.
QUARANTINE_ENABLED = env_bool("QUARANTINE_ENABLED", False)
QUARANTINE_SIMULATION = env_bool("QUARANTINE_SIMULATION", True)
QUARANTINE_ALLOWED_CIDRS = env_list("QUARANTINE_ALLOWED_CIDRS")
QUARANTINE_PROTECTED_IPS = set(env_list("QUARANTINE_PROTECTED_IPS"))
DASHBOARD_HOST_IP = os.getenv("DASHBOARD_HOST_IP", "")
if PFSENSE_HOST:
    QUARANTINE_PROTECTED_IPS.add(PFSENSE_HOST)
if DASHBOARD_HOST_IP:
    QUARANTINE_PROTECTED_IPS.add(DASHBOARD_HOST_IP)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
LLM_MODEL = os.getenv("LLM_MODEL", "mistral:7b")
AUTO_ANALYZE_WITH_LLM = env_bool("AUTO_ANALYZE_WITH_LLM", False)

ISOLATION_THRESHOLD = int(os.getenv("ISOLATION_THRESHOLD", "75"))
FALSE_POSITIVE_THRESHOLD = int(os.getenv("FALSE_POSITIVE_THRESHOLD", "40"))
BUSINESS_CRITICAL_ASSETS = set(env_list("BUSINESS_CRITICAL_ASSETS"))

SECRET_KEY = os.getenv("SECRET_KEY", "")
COOKIE_SECURE = env_bool("COOKIE_SECURE", False)
LOGIN_RATE_LIMIT_ATTEMPTS = int(os.getenv("LOGIN_RATE_LIMIT_ATTEMPTS", "5"))
LOGIN_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "300"))
ALERT_RETENTION_DAYS = int(os.getenv("ALERT_RETENTION_DAYS", "30"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
NOTIFICATIONS_ENABLED = env_bool("NOTIFICATIONS_ENABLED", False)
NOTIFY_ON_GRAVITY = set(env_list("NOTIFY_ON_GRAVITY") or ["Critique"])
ELASTIC_ENABLED = env_bool("ELASTIC_ENABLED", False)
ELASTIC_URL = os.getenv("ELASTIC_URL", "https://localhost:9200")
ELASTIC_USERNAME = os.getenv("ELASTIC_USERNAME", "")
ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD", "")
ELASTIC_VERIFY_TLS = env_bool("ELASTIC_VERIFY_TLS", False)
ELASTIC_INDEX_PREFIX = os.getenv("ELASTIC_INDEX_PREFIX", "akwaba").strip() or "akwaba"
KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601")

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_STARTTLS = env_bool("SMTP_STARTTLS", True)
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", SMTP_USER)
ALERT_EMAILS = env_list("ALERT_EMAILS")

SMS_PROVIDER = os.getenv("SMS_PROVIDER", "twilio")
ALERT_PHONES = env_list("ALERT_PHONES")
TWILIO_SID = os.getenv("TWILIO_SID", "")
TWILIO_TOKEN = os.getenv("TWILIO_TOKEN", "")
TWILIO_FROM = os.getenv("TWILIO_FROM", "")
ORANGE_TOKEN = os.getenv("ORANGE_TOKEN", "")
ORANGE_SENDER = os.getenv("ORANGE_SENDER", "RSSI")
SUPPORTED_LANGUAGES = ["fr", "en", "ff"]


