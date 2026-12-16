from datetime import datetime
import json

from werkzeug.security import check_password_hash, generate_password_hash

from database.db import db


class Tenant(db.Model):
    __tablename__ = "tenants"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    slug = db.Column(db.String(50), unique=True, nullable=False)
    plan = db.Column(db.String(20), default="essentiel")
    api_token = db.Column(db.String(64), unique=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    users = db.relationship("User", backref="tenant", lazy=True)
    alerts = db.relationship("Alert", backref="tenant", lazy=True)

    def to_dict(self):
        return {"id": self.id, "name": self.name, "slug": self.slug, "plan": self.plan,
                "is_active": self.is_active, "created_at": self.created_at.isoformat()}


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    tenant_id = db.Column(db.Integer, db.ForeignKey("tenants.id"), nullable=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="user_gerant")
    full_name = db.Column(db.String(100))
    is_active = db.Column(db.Boolean, default=True)
    last_login = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {"id": self.id, "email": self.email, "role": self.role,
                "full_name": self.full_name, "tenant_id": self.tenant_id}


class Alert(db.Model):
    __tablename__ = "alerts"
    id = db.Column(db.Integer, primary_key=True)
    tenant_id = db.Column(db.Integer, db.ForeignKey("tenants.id"), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    source_ip = db.Column(db.String(50))
    dest_ip = db.Column(db.String(50))
    machine_name = db.Column(db.String(100))
    alert_msg = db.Column(db.Text)
    signature_id = db.Column(db.String(80))
    flow_id = db.Column(db.String(80))
    severity = db.Column(db.String(20))
    gravity = db.Column(db.String(20))
    priority_score = db.Column(db.Integer, default=0)
    business_impact = db.Column(db.String(20), default="normal")
    should_isolate = db.Column(db.Boolean, default=False)
    isolated = db.Column(db.Boolean, default=False)
    occurrence_count = db.Column(db.Integer, default=1)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    viewed_at = db.Column(db.DateTime, nullable=True)
    analysis_json = db.Column(db.Text)
    signature_hash = db.Column(db.String(64), unique=True, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        try:
            analysis = json.loads(self.analysis_json) if self.analysis_json else {}
        except (TypeError, json.JSONDecodeError):
            analysis = {}
        return {
            "id": self.id, "tenant_id": self.tenant_id, "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip, "dest_ip": self.dest_ip, "machine_name": self.machine_name,
            "alert": self.alert_msg, "signature_id": self.signature_id, "flow_id": self.flow_id,
            "severity": self.severity, "gravity": self.gravity, "priority_score": self.priority_score,
            "business_impact": self.business_impact, "should_isolate": self.should_isolate,
            "isolated": self.isolated, "occurrences": self.occurrence_count or 1,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "viewed": bool(self.viewed_at), "analysis": analysis,
        }


class Incident(db.Model):
    __tablename__ = "incidents"
    id = db.Column(db.Integer, primary_key=True)
    tenant_id = db.Column(db.Integer, db.ForeignKey("tenants.id"), nullable=False)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id"))
    assigned_user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    title = db.Column(db.String(200), nullable=True)
    priority_score = db.Column(db.Integer, default=0)
    opened_at = db.Column(db.DateTime, default=datetime.utcnow)
    closed_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), default="open")
    notes = db.Column(db.Text, nullable=True)
    evidence_json = db.Column(db.Text, default="[]")
    alert = db.relationship("Alert", backref="incident")
    assigned_user = db.relationship("User", foreign_keys=[assigned_user_id])

    def to_dict(self):
        try:
            evidence = json.loads(self.evidence_json or "[]")
        except json.JSONDecodeError:
            evidence = []
        return {"id": self.id, "tenant_id": self.tenant_id, "alert_id": self.alert_id,
                "title": self.title, "priority_score": self.priority_score, "opened_at": self.opened_at.isoformat(),
                "closed_at": self.closed_at.isoformat() if self.closed_at else None, "status": self.status,
                "notes": self.notes, "evidence": evidence, "assigned_user_id": self.assigned_user_id,
                "assigned_user": self.assigned_user.full_name if self.assigned_user else None,
                "alert": self.alert.to_dict() if self.alert else None,
                "timeline": [{"at": self.opened_at.isoformat(), "event": "opened"}]
                + ([{"at": self.alert.first_seen.isoformat(), "event": "first_alert"}, {"at": self.alert.last_seen.isoformat(), "event": "last_activity"}]
                   if self.alert and self.alert.first_seen and self.alert.last_seen else [])
                + ([{"at": self.closed_at.isoformat(), "event": "closed"}] if self.closed_at else [])}


class IsolationEvent(db.Model):
    __tablename__ = "isolation_events"
    id = db.Column(db.Integer, primary_key=True)
    tenant_id = db.Column(db.Integer, db.ForeignKey("tenants.id"), nullable=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id"), nullable=True)
    ip = db.Column(db.String(50), nullable=False)
    action = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(40), nullable=False)
    reason = db.Column(db.Text)
    actor = db.Column(db.String(120))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {"id": self.id, "tenant_id": self.tenant_id, "alert_id": self.alert_id, "ip": self.ip,
                "action": self.action, "status": self.status, "reason": self.reason, "actor": self.actor,
                "created_at": self.created_at.isoformat()}


class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    id = db.Column(db.Integer, primary_key=True)
    tenant_id = db.Column(db.Integer, nullable=True)
    user_id = db.Column(db.Integer, nullable=True)
    event = db.Column(db.String(80), nullable=False)
    details = db.Column(db.Text)
    remote_addr = db.Column(db.String(64))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class CollectorState(db.Model):
    __tablename__ = "collector_states"
    id = db.Column(db.Integer, primary_key=True)
    source_name = db.Column(db.String(80), unique=True, nullable=False)
    eve_path = db.Column(db.String(500), nullable=False)
    offset = db.Column(db.Integer, default=0, nullable=False)
    file_size = db.Column(db.Integer, default=0, nullable=False)
    file_mtime = db.Column(db.DateTime, nullable=True)
    last_event_timestamp = db.Column(db.String(80), nullable=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {"source_name": self.source_name, "eve_path": self.eve_path, "offset": self.offset,
                "file_size": self.file_size, "file_mtime": self.file_mtime.isoformat() if self.file_mtime else None,
                "last_event_timestamp": self.last_event_timestamp,
                "updated_at": self.updated_at.isoformat() if self.updated_at else None}


