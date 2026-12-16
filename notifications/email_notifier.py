import html
import smtplib
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from config.logging import logger
from config.settings import ALERT_EMAILS, SMTP_FROM_EMAIL, SMTP_HOST, SMTP_PASS, SMTP_PORT, SMTP_STARTTLS, SMTP_USER


class EmailNotifier:
    def __init__(self):
        self.smtp_host = SMTP_HOST
        self.smtp_port = SMTP_PORT
        self.smtp_user = SMTP_USER
        self.smtp_pass = SMTP_PASS
        self.from_email = SMTP_FROM_EMAIL or SMTP_USER
        self.to_emails = ALERT_EMAILS
        self.enabled = bool(self.smtp_host and self.smtp_user and self.smtp_pass and self.from_email and self.to_emails)

    def status(self) -> dict:
        return {
            "channel": "email",
            "enabled": self.enabled,
            "configured": self.enabled,
            "host": self.smtp_host,
            "port": self.smtp_port,
            "from": self.from_email,
            "recipients": len(self.to_emails),
        }

    def send_alert(self, alert: dict, analysis: dict | None = None) -> bool:
        if not self.enabled:
            logger.info("Email notifier not configured; skipping")
            return False

        analysis = analysis or {}
        decide = analysis.get("decide", {}) if isinstance(analysis, dict) else {}
        playbook = analysis.get("playbook", {}) if isinstance(analysis, dict) else {}
        gravity = decide.get("gravity") or alert.get("gravity") or "Moyen"
        isolate = decide.get("isolate", alert.get("should_isolate", False))
        steps = playbook.get("etapes") or playbook.get("actions_immediates") or []

        machine = html.escape(str(alert.get("machine_name") or alert.get("source_ip") or "Inconnu"))
        source_ip = html.escape(str(alert.get("source_ip") or "-"))
        dest_ip = html.escape(str(alert.get("dest_ip") or "-"))
        signature = html.escape(str(alert.get("alert") or alert.get("alert_msg") or "Alerte inconnue"))
        diagnostic = html.escape(str(playbook.get("diagnostic") or "Analyse disponible dans le dashboard."))
        prevention = html.escape(str(playbook.get("prevention") or ""))
        steps_html = "".join(f"<li>{html.escape(str(step))}</li>" for step in steps[:12])
        color = {"Critique": "#ef4444", "Élevé": "#f59e0b", "Moyen": "#eab308", "Faible": "#10b981"}.get(gravity, "#3b82f6")

        subject = f"[{gravity}] Akwaba Shield - {machine}"
        body = f"""
        <html><body style="font-family:Arial,sans-serif;color:#111827;background:#f8fafc;padding:18px;">
          <div style="max-width:760px;background:#ffffff;border:1px solid #e5e7eb;border-radius:8px;padding:20px;">
            <h2 style="margin:0 0 12px;color:#111827;">Alerte sécurité détectée</h2>
            <p style="margin:0 0 18px;color:#64748b;">Notification automatique Akwaba Shield - {datetime.utcnow().strftime('%d/%m/%Y %H:%M:%S')} UTC</p>
            <table style="width:100%;border-collapse:collapse;margin-bottom:18px;">
              <tr><td style="padding:8px;color:#64748b;">Machine</td><td style="padding:8px;font-weight:700;">{machine}</td></tr>
              <tr><td style="padding:8px;color:#64748b;">IP source</td><td style="padding:8px;">{source_ip}</td></tr>
              <tr><td style="padding:8px;color:#64748b;">IP destination</td><td style="padding:8px;">{dest_ip}</td></tr>
              <tr><td style="padding:8px;color:#64748b;">Signature</td><td style="padding:8px;">{signature}</td></tr>
              <tr><td style="padding:8px;color:#64748b;">Gravité</td><td style="padding:8px;color:{color};font-weight:800;">{html.escape(str(gravity))}</td></tr>
              <tr><td style="padding:8px;color:#64748b;">Action</td><td style="padding:8px;">{'Isolation recommandée ou déclenchée' if isolate else 'Surveillance et investigation'}</td></tr>
            </table>
            <h3 style="margin:0 0 8px;color:#111827;">Diagnostic</h3>
            <p style="line-height:1.55;color:#374151;">{diagnostic}</p>
            <h3 style="margin:16px 0 8px;color:#111827;">Playbook</h3>
            <ol style="line-height:1.7;color:#374151;">{steps_html or '<li>Ouvrir le dashboard et qualifier l\'alerte.</li>'}</ol>
            {f'<p style="margin-top:16px;color:#374151;"><strong>Prévention :</strong> {prevention}</p>' if prevention else ''}
          </div>
        </body></html>
        """

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = self.from_email
            msg["To"] = ", ".join(self.to_emails)
            msg.attach(MIMEText(body, "html", "utf-8"))

            if self.smtp_port == 465:
                with smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, timeout=15) as server:
                    server.login(self.smtp_user, self.smtp_pass)
                    server.sendmail(self.from_email, self.to_emails, msg.as_string())
            else:
                with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=15) as server:
                    if SMTP_STARTTLS:
                        server.starttls()
                    server.login(self.smtp_user, self.smtp_pass)
                    server.sendmail(self.from_email, self.to_emails, msg.as_string())

            logger.info("Email alert sent recipients=%d gravity=%s", len(self.to_emails), gravity)
            return True
        except Exception:
            logger.exception("Email alert failed")
            return False
