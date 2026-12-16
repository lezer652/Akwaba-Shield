import requests

from config.logging import logger
from config.settings import (
    ALERT_PHONES,
    ORANGE_SENDER,
    ORANGE_TOKEN,
    SMS_PROVIDER,
    TWILIO_FROM,
    TWILIO_SID,
    TWILIO_TOKEN,
)


class SMSNotifier:
    def __init__(self):
        self.provider = SMS_PROVIDER.lower().strip()
        self.account_sid = TWILIO_SID
        self.auth_token = TWILIO_TOKEN
        self.from_number = TWILIO_FROM
        self.orange_token = ORANGE_TOKEN
        self.orange_sender = ORANGE_SENDER
        self.to_numbers = ALERT_PHONES
        self.enabled = self._configured()

    def _configured(self) -> bool:
        if not self.to_numbers:
            return False
        if self.provider == "twilio":
            return bool(self.account_sid and self.auth_token and self.from_number)
        if self.provider == "orange":
            return bool(self.orange_token and self.orange_sender)
        return False

    def status(self) -> dict:
        return {
            "channel": "sms",
            "enabled": self.enabled,
            "configured": self.enabled,
            "provider": self.provider,
            "recipients": len(self.to_numbers),
            "from": self.from_number if self.provider == "twilio" else self.orange_sender,
        }

    def send_alert(self, alert: dict, gravity: str | None = None) -> bool:
        if not self.enabled:
            logger.info("SMS notifier not configured; skipping")
            return False

        gravity = gravity or alert.get("gravity") or "Moyen"
        marker = {"Critique": "CRITIQUE", "Élevé": "ELEVE", "Moyen": "MOYEN", "Faible": "FAIBLE"}.get(gravity, str(gravity).upper())
        message = (
            f"Akwaba Shield [{marker}]\n"
            f"Machine: {alert.get('machine_name') or alert.get('source_ip') or '-'}\n"
            f"IP: {alert.get('source_ip') or '-'} -> {alert.get('dest_ip') or '-'}\n"
            f"{str(alert.get('alert') or alert.get('alert_msg') or 'Alerte')[:120]}\n"
            "Ouvrir le dashboard pour qualification."
        )

        try:
            if self.provider == "twilio":
                return self._send_twilio(message)
            if self.provider == "orange":
                return self._send_orange(message)
            logger.warning("Unsupported SMS provider=%s", self.provider)
            return False
        except Exception:
            logger.exception("SMS alert failed")
            return False

    def _send_twilio(self, message: str) -> bool:
        url = f"https://api.twilio.com/2010-04-01/Accounts/{self.account_sid}/Messages.json"
        ok = True
        for number in self.to_numbers:
            response = requests.post(
                url,
                data={"Body": message, "From": self.from_number, "To": number},
                auth=(self.account_sid, self.auth_token),
                timeout=15,
            )
            if response.status_code >= 300:
                ok = False
                logger.error("Twilio SMS failed to=%s status=%s body=%s", number, response.status_code, response.text[:300])
        if ok:
            logger.info("SMS alert sent via Twilio recipients=%d", len(self.to_numbers))
        return ok

    def _send_orange(self, message: str) -> bool:
        ok = True
        for number in self.to_numbers:
            response = requests.post(
                "https://api.orange.com/smsmessaging/v1/outbound/tel%3A%2B237/requests",
                headers={"Authorization": f"Bearer {self.orange_token}", "Content-Type": "application/json"},
                json={
                    "outboundSMSMessageRequest": {
                        "address": f"tel:{number}",
                        "senderAddress": f"tel:{self.orange_sender}",
                        "outboundSMSTextMessage": {"message": message},
                    }
                },
                timeout=15,
            )
            if response.status_code >= 300:
                ok = False
                logger.error("Orange SMS failed to=%s status=%s body=%s", number, response.status_code, response.text[:300])
        if ok:
            logger.info("SMS alert sent via Orange recipients=%d", len(self.to_numbers))
        return ok
