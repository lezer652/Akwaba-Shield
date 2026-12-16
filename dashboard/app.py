import hashlib
import json
import os
import threading
import time
import requests
import socket
from datetime import datetime, timedelta

from flask import Flask, Response, jsonify, render_template, request, send_file, stream_with_context
from sqlalchemy import func, text

from config.logging import logger
from config.settings import ALERT_RETENTION_DAYS, AUTO_ANALYZE_WITH_LLM, NOTIFICATIONS_ENABLED, NOTIFY_ON_GRAVITY, SECRET_KEY, OLLAMA_URL, LLM_MODEL
from core.alert_collector import AlertCollector
from core.elastic_exporter import ElasticExporter
from dashboard.auth import login_required, role_required
from dashboard.auth_routes import auth_bp
from database.db import db, commit_with_retry, init_db
from database.models import Alert, Incident, IsolationEvent, User
from notifications.email_notifier import EmailNotifier
from notifications.sms_notifier import SMSNotifier
from core.soc_knowledge_base import (
    delete_soc_knowledge,
    enrich_analysis_with_knowledge,
    list_soc_knowledge,
    match_soc_knowledge,
    upsert_soc_knowledge,
)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["SECRET_KEY"] = SECRET_KEY or os.urandom(32).hex()
init_db(app)
app.register_blueprint(auth_bp)
collector = AlertCollector()
email_notifier = EmailNotifier()
sms_notifier = SMSNotifier()
elastic_exporter = ElasticExporter()
_collector_started = False


def _user_query(model, user):
    query = model.query
    return query if user.get("role") == "super_admin" else query.filter(model.tenant_id == user.get("tenant_id"))


def _period_config(period: str, default: str = "24h"):
    configs = {
        "24h": {"hours": 24, "label": "Dernieres 24 heures", "filename": "24h"},
        "7d": {"hours": 168, "label": "Derniers 7 jours", "filename": "7j"},
        "30d": {"hours": 720, "label": "Derniers 30 jours", "filename": "30j"},
        "all": {"hours": 87600, "label": "Historique complet", "filename": "all"},
    }
    return period if period in configs else default, configs.get(period, configs[default])

def _parse_timestamp(value):
    if not value:
        return datetime.utcnow()
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except (AttributeError, ValueError):
        return datetime.utcnow()


def cleanup_old_alerts():
    cutoff = datetime.utcnow() - timedelta(days=ALERT_RETENTION_DAYS)
    deleted = Alert.query.filter(Alert.last_seen < cutoff).delete(synchronize_session=False)
    if deleted:
        commit_with_retry()
        logger.info("Retention cleanup removed=%d", deleted)


def build_alert_hash(alert: dict) -> str:
    raw = "|".join(str(alert.get(key, "")) for key in ("timestamp", "source_ip", "dest_ip", "signature_id", "flow_id", "alert"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _analysis_is_llm(analysis: dict) -> bool:
    return isinstance(analysis, dict) and analysis.get("_meta", {}).get("source") == "llm"


def find_cached_analysis(alert: dict) -> dict | None:
    candidates = Alert.query.filter(Alert.source_ip == alert.get("source_ip"), Alert.alert_msg == alert.get("alert"))
    if alert.get("dest_ip"):
        candidates = candidates.filter(Alert.dest_ip == alert.get("dest_ip"))
    for cached in candidates.order_by(Alert.last_seen.desc()).limit(20):
        try:
            analysis = json.loads(cached.analysis_json or "{}")
        except json.JSONDecodeError:
            continue
        if _analysis_is_llm(analysis):
            return analysis
    return None



def find_recent_alert_group(alert: dict, tenant_id=1, window_hours: int = 1):
    now = _parse_timestamp(alert.get("timestamp"))
    return Alert.query.filter(Alert.tenant_id == tenant_id, Alert.source_ip == alert.get("source_ip"),
                              Alert.dest_ip == alert.get("dest_ip"), Alert.alert_msg == alert.get("alert"),
                              Alert.last_seen >= now - timedelta(hours=window_hours)).order_by(Alert.last_seen.desc()).first()

def analyze_collected_alert(alert: dict, use_llm: bool = False) -> dict:
    cached = find_cached_analysis(alert) if use_llm else None
    if cached:
        decide = cached.get("decide", {})
        alert.update({"gravity": decide.get("gravity", "Moyen"), "should_isolate": decide.get("isolate", False), "analysis": cached})
        return alert
    result = collector.decision_engine.process_alert(alert, use_llm=use_llm)
    analysis = result.get("analysis", {})
    analysis.setdefault("_meta", {})["source"] = "llm" if use_llm and "error" not in analysis else "fallback"
    alert.update({"gravity": result.get("gravity", "Moyen"), "should_isolate": result.get("should_isolate", False),
                  "priority_score": result.get("priority_score", result.get("score", 0)), "business_impact": result.get("business_impact", "normal"),
                  "analysis": analysis, "quarantine": result.get("quarantine")})
    return alert



def _notification_allowed(gravity: str | None) -> bool:
    return bool(NOTIFICATIONS_ENABLED and (gravity or "") in NOTIFY_ON_GRAVITY)


def _send_notifications_for_alert(alert_id: int) -> None:
    with app.app_context():
        alert = db.session.get(Alert, alert_id)
        if not alert or not _notification_allowed(alert.gravity):
            return
        try:
            analysis = json.loads(alert.analysis_json or "{}")
        except json.JSONDecodeError:
            analysis = {}
        alert_dict = alert.to_dict()
        results = {
            "email": email_notifier.send_alert(alert_dict, analysis),
            "sms": sms_notifier.send_alert(alert_dict, alert.gravity),
        }
        logger.info("Notification results alert_id=%s results=%s", alert_id, results)


def _queue_alert_notifications(alert_id: int) -> None:
    if not NOTIFICATIONS_ENABLED:
        return
    threading.Thread(target=_send_notifications_for_alert, args=(alert_id,), daemon=True, name=f"notify-{alert_id}").start()



def _queue_elastic_export(kind: str, payload: dict) -> None:
    if not elastic_exporter.configured:
        return

    def worker():
        if kind == "alerts":
            elastic_exporter.export_alert(payload)
        elif kind == "incidents":
            elastic_exporter.export_incident(payload)
        elif kind == "isolations":
            elastic_exporter.export_isolation(payload)

    threading.Thread(target=worker, daemon=True, name=f"elastic-{kind}").start()

def _record_isolation(alert: Alert, result: dict | None, action="isolate", actor="system"):
    if not result:
        return None
    event = IsolationEvent(tenant_id=alert.tenant_id, alert_id=alert.id, ip=alert.source_ip or "", action=action,
                           status=result.get("status", "unknown"), reason=result.get("reason") or result.get("message") or alert.alert_msg, actor=actor)
    db.session.add(event)
    if result.get("status") in {"isolated", "simulated", "already_isolated"}:
        alert.isolated = True
    return event


def _sync_isolation_state(user) -> list[str]:
    active_ips = set(collector.decision_engine.quarantine.list_isolated())
    query = _user_query(Alert, user)
    alerts = query.filter(Alert.isolated.is_(True) | Alert.source_ip.in_(active_ips)).all() if active_ips else query.filter(Alert.isolated.is_(True)).all()
    changed = False
    for alert in alerts:
        current = bool(alert.source_ip in active_ips)
        if alert.isolated != current:
            alert.isolated = current
            changed = True
    if changed:
        commit_with_retry()
    return sorted(active_ips)

def save_collected_alert(alert: dict, sig_hash: str, tenant_id=1) -> bool:
    if Alert.query.filter_by(signature_hash=sig_hash).first():
        return False
    now = _parse_timestamp(alert.get("timestamp"))
    group = Alert.query.filter(Alert.tenant_id == tenant_id, Alert.source_ip == alert.get("source_ip"),
                               Alert.dest_ip == alert.get("dest_ip"), Alert.alert_msg == alert.get("alert"),
                               Alert.last_seen >= now - timedelta(hours=1)).order_by(Alert.last_seen.desc()).first()
    if group:
        group.occurrence_count = (group.occurrence_count or 1) + 1
        group.last_seen = now
        group.timestamp = now
        group.priority_score = max(group.priority_score or 0, alert.get("priority_score", 0))
        commit_with_retry()
        _queue_elastic_export("alerts", group.to_dict())
        return True
    item = Alert(tenant_id=tenant_id, timestamp=now, first_seen=now, last_seen=now, source_ip=alert.get("source_ip"),
                 dest_ip=alert.get("dest_ip"), machine_name=alert.get("machine_name"), alert_msg=alert.get("alert"),
                 signature_id=alert.get("signature_id"), flow_id=alert.get("flow_id"), severity=alert.get("severity"),
                 gravity=alert.get("gravity", "Moyen"), priority_score=alert.get("priority_score", 0),
                 business_impact=alert.get("business_impact", "normal"), should_isolate=alert.get("should_isolate", False),
                 analysis_json=json.dumps(alert.get("analysis", {}), ensure_ascii=False), signature_hash=sig_hash)
    db.session.add(item)
    db.session.flush()
    isolation_event = _record_isolation(item, alert.get("quarantine"))
    commit_with_retry()
    _queue_elastic_export("alerts", item.to_dict())
    if isolation_event:
        _queue_elastic_export("isolations", isolation_event.to_dict())
    _queue_alert_notifications(item.id)
    return True


def background_collector():
    while True:
        with app.app_context():
            try:
                cleanup_old_alerts()
                for alert in (collector.read_eve_ssh() if not collector.simulation_mode else []):
                    sig_hash = build_alert_hash(alert)
                    if Alert.query.filter_by(signature_hash=sig_hash).first():
                        continue
                    unseen_signature = not Alert.query.filter_by(alert_msg=alert.get("alert")).first()
                    use_llm = AUTO_ANALYZE_WITH_LLM and (alert.get("severity") == "critical" or unseen_signature)
                    analyze_collected_alert(alert, use_llm=use_llm)
                    save_collected_alert(alert, sig_hash)
            except Exception:
                db.session.rollback()
                logger.exception("Collector cycle failed")
        time.sleep(5)


def start_background_collector():
    global _collector_started
    if not _collector_started:
        threading.Thread(target=background_collector, daemon=True, name="eve-collector").start()
        _collector_started = True


@app.route("/")
@login_required
def home():
    return render_template("index.html")


@app.route("/api/alerts")
@login_required
def get_alerts():
    user = request.current_user
    period = request.args.get("period", "7d")
    hours = {"24h": 24, "7d": 168, "30d": 720, "all": 87600}.get(period, 168)
    query = _user_query(Alert, user).filter(Alert.last_seen >= datetime.utcnow() - timedelta(hours=hours))
    for column, key in ((Alert.source_ip, "ip"), (Alert.alert_msg, "signature"), (Alert.gravity, "gravity")):
        if request.args.get(key):
            query = query.filter(column.ilike(f"%{request.args[key]}%"))
    isolated = request.args.get("isolated")
    if isolated in {"true", "false"}:
        query = query.filter(Alert.isolated == (isolated == "true"))
    return jsonify([item.to_dict() for item in query.order_by(Alert.priority_score.desc(), Alert.last_seen.desc()).limit(500).all()])



@app.route("/api/soc-knowledge")
@login_required
def soc_knowledge():
    query = (request.args.get("q") or "").strip().lower()
    entries = list_soc_knowledge()
    if query:
        entries = [entry for entry in entries if query in (entry.get("title", "") + " " + " ".join(entry.get("signature_patterns", []))).lower()]
    return jsonify(entries)


@app.route("/api/soc-knowledge/match")
@login_required
def soc_knowledge_match():
    signature = request.args.get("signature", "")
    signature_id = request.args.get("signature_id", "")
    return jsonify(match_soc_knowledge(signature, signature_id) or {})


@app.route("/api/soc-knowledge", methods=["POST"] )
@role_required("super_admin")
def soc_knowledge_create():
    try:
        return jsonify(upsert_soc_knowledge(request.get_json(silent=True) or {})), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/soc-knowledge/<entry_id>", methods=["PUT"] )
@role_required("super_admin")
def soc_knowledge_update(entry_id):
    try:
        return jsonify(upsert_soc_knowledge(request.get_json(silent=True) or {}, entry_id))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/soc-knowledge/<entry_id>", methods=["DELETE"] )
@role_required("super_admin")
def soc_knowledge_delete(entry_id):
    if not delete_soc_knowledge(entry_id):
        return jsonify({"error": "Fiche introuvable."}), 404
    return jsonify({"deleted": True})


@app.route("/api/alerts/unseen-count")
@login_required
def unseen_count():
    return jsonify({"count": _user_query(Alert, request.current_user).filter(Alert.viewed_at.is_(None)).count()})


@app.route("/api/alerts/<int:alert_id>/view", methods=["POST"])
@login_required
def mark_alert_viewed(alert_id):
    alert = _user_query(Alert, request.current_user).filter_by(id=alert_id).first_or_404()
    alert.viewed_at = datetime.utcnow()
    commit_with_retry()
    return jsonify(alert.to_dict())


@app.route("/api/alerts/<int:alert_id>/analyze-stream", methods=["POST"])
@login_required
def analyze_alert_stream(alert_id):
    alert = _user_query(Alert, request.current_user).filter_by(id=alert_id).first_or_404()
    alert_data = alert.to_dict()

    def generate():
        full_response = ""
        try:
            for token in collector.decision_engine.llm.analyze_with_ooda_stream(alert_data):
                full_response += token
                yield f"data: {json.dumps({'token': token})}\n\n"
            content = full_response.replace("```json", "").replace("```", "").strip()
            try:
                analysis = json.loads(content)
            except json.JSONDecodeError:
                analysis = collector.decision_engine._fallback_analysis(alert_data)
            analysis = enrich_analysis_with_knowledge(analysis, alert_data)
            analysis.setdefault("_meta", {})["source"] = "llm"
            with app.app_context():
                current = db.session.get(Alert, alert_id)
                current.analysis_json = json.dumps(analysis, ensure_ascii=False)
                decide = analysis.get("decide", {})
                current.gravity = decide.get("gravity", current.gravity)
                commit_with_retry()
                _queue_elastic_export("alerts", current.to_dict())
            yield f"data: {json.dumps({'done': True, 'analysis': analysis})}\n\n"

        except Exception as exc:
            logger.exception("On-demand LLM analysis failed alert_id=%s", alert_id)
            yield f"data: {json.dumps({'error': str(exc)})}\n\n"
    return Response(stream_with_context(generate()), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/alerts/<int:alert_id>/isolate", methods=["POST"])
@role_required("super_admin")
def isolate_alert(alert_id):
    alert = _user_query(Alert, request.current_user).filter_by(id=alert_id).first_or_404()
    data = request.get_json(silent=True) or {}
    reason = data.get("reason") or alert.alert_msg or "Manual dashboard isolation"
    result = collector.decision_engine.quarantine.isolate(alert.source_ip or "", reason)
    isolation_event = _record_isolation(alert, result, actor=request.current_user.get("email", "analyst"))
    commit_with_retry()
    _queue_elastic_export("alerts", alert.to_dict())
    if isolation_event:
        _queue_elastic_export("isolations", isolation_event.to_dict())
    _sync_isolation_state(request.current_user)
    return jsonify({"result": result, "alert": alert.to_dict(), "quarantine": collector.decision_engine.quarantine.status()})


@app.route("/api/isolations")
@login_required
def isolations():
    active = _sync_isolation_state(request.current_user)
    details = collector.decision_engine.quarantine.list_isolated_details()
    events = _user_query(IsolationEvent, request.current_user).order_by(IsolationEvent.created_at.desc()).limit(200).all()
    status = collector.decision_engine.quarantine.status(active)
    return jsonify({"active_ips": active, "active": details, "history": [event.to_dict() for event in events], "status": status})


@app.route("/api/isolations/<ip>/release", methods=["POST"])
@role_required("super_admin")
def release_machine(ip):
    user = request.current_user
    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or "").strip()
    if len(reason) < 8:
        return jsonify({"status": "refused", "reason": "Une raison de liberation d'au moins 8 caracteres est obligatoire."}), 400
    result = collector.decision_engine.quarantine.release(ip)
    query = _user_query(Alert, user).filter(Alert.source_ip == ip)
    if result.get("status") in {"released", "simulated", "not_found"}:
        query.update({Alert.isolated: False}, synchronize_session=False)
    isolation_event = IsolationEvent(tenant_id=user.get("tenant_id"), ip=ip, action="release", status=result.get("status", "unknown"),
                                    reason=reason[:1000], actor=user.get("email"))
    db.session.add(isolation_event)
    commit_with_retry()
    _queue_elastic_export("isolations", isolation_event.to_dict())
    _sync_isolation_state(user)
    return jsonify({**result, "reason": reason[:1000], "quarantine": collector.decision_engine.quarantine.status()})


@app.route("/api/incidents", methods=["GET", "POST"])
@login_required
def incidents():
    user = request.current_user
    if request.method == "GET":
        query = _user_query(Incident, user)
        if request.args.get("status"):
            query = query.filter_by(status=request.args["status"])
        return jsonify([incident.to_dict() for incident in query.order_by(Incident.opened_at.desc()).all()])
    data = request.get_json(silent=True) or {}
    alert = _user_query(Alert, user).filter_by(id=data.get("alert_id")).first_or_404()
    incident = Incident(tenant_id=alert.tenant_id, alert_id=alert.id, title=(data.get("title") or alert.alert_msg or "Incident")[:200],
                        priority_score=alert.priority_score or 0, notes=data.get("notes", ""), assigned_user_id=data.get("assigned_user_id"))
    db.session.add(incident)
    commit_with_retry()
    _queue_elastic_export("incidents", incident.to_dict())
    return jsonify(incident.to_dict()), 201


@app.route("/api/incident-assignees")
@login_required
def incident_assignees():
    users = _user_query(User, request.current_user).filter_by(is_active=True).order_by(User.full_name.asc(), User.email.asc()).all()
    return jsonify([{"id": user.id, "name": user.full_name or user.email, "email": user.email, "role": user.role} for user in users])

@app.route("/api/incidents/<int:incident_id>", methods=["PATCH"])
@login_required
def update_incident(incident_id):
    incident = _user_query(Incident, request.current_user).filter_by(id=incident_id).first_or_404()
    data = request.get_json(silent=True) or {}
    if "status" in data:
        if data["status"] not in {"open", "investigating", "contained", "closed"}:
            return jsonify({"error": "Statut invalide"}), 400
        incident.status = data["status"]
        incident.closed_at = datetime.utcnow() if incident.status == "closed" else None
    if "notes" in data:
        incident.notes = data["notes"][:10000]
    if "priority_score" in data:
        try:
            incident.priority_score = max(0, min(100, int(data["priority_score"])))
        except (TypeError, ValueError):
            return jsonify({"error": "Priorité invalide"}), 400
    if "assigned_user_id" in data:
        if data["assigned_user_id"] in (None, "", 0, "0"):
            incident.assigned_user_id = None
        else:
            assigned = _user_query(User, request.current_user).filter_by(id=data["assigned_user_id"]).first()
            if not assigned:
                return jsonify({"error": "Utilisateur non disponible"}), 400
            incident.assigned_user_id = assigned.id
    if "evidence" in data:
        if not isinstance(data["evidence"], list):
            return jsonify({"error": "Evidence doit être une liste"}), 400
        incident.evidence_json = json.dumps(data["evidence"], ensure_ascii=False)
    commit_with_retry()
    _queue_elastic_export("incidents", incident.to_dict())
    return jsonify(incident.to_dict())

@app.route("/api/incidents/<int:incident_id>/report", methods=["POST"])
@login_required
def incident_report(incident_id):
    incident = _user_query(Incident, request.current_user).filter_by(id=incident_id).first_or_404()
    from reports.pdf_generator import PDFGenerator
    filepath = PDFGenerator().generate_daily_report([incident.alert.to_dict()] if incident.alert else [])
    return send_file(filepath, as_attachment=True, download_name=f"incident-{incident.id}.pdf")


@app.route("/api/dashboard/metrics")
@login_required
def dashboard_metrics():
    user = request.current_user
    period = request.args.get("period", "24h")
    hours = {"24h": 24, "7d": 168, "30d": 720, "all": 87600}.get(period, 24)
    query = _user_query(Alert, user).filter(Alert.last_seen >= datetime.utcnow() - timedelta(hours=hours))
    alerts = query.all()
    def top(column):
        rows = query.with_entities(column, func.sum(Alert.occurrence_count).label("count")).group_by(column).order_by(func.sum(Alert.occurrence_count).desc()).limit(10).all()
        return [{"value": value or "—", "count": count or 0} for value, count in rows]
    return jsonify({"period": period, "total": sum(a.occurrence_count or 1 for a in alerts), "unseen": query.filter(Alert.viewed_at.is_(None)).count(),
                    "top_source_ips": top(Alert.source_ip), "top_signatures": top(Alert.alert_msg), "top_endpoints": top(Alert.machine_name),
                    "incidents_open": _user_query(Incident, user).filter(Incident.status != "closed").count()})



@app.route("/api/notifications/status")
@login_required
def notification_status():
    return jsonify({
        "enabled": NOTIFICATIONS_ENABLED,
        "notify_on_gravity": sorted(NOTIFY_ON_GRAVITY),
        "email": email_notifier.status(),
        "sms": sms_notifier.status(),
    })


@app.route("/api/notifications/test", methods=["POST"])
@role_required("super_admin")
def notification_test():
    data = request.get_json(silent=True) or {}
    channel = data.get("channel", "all")
    sample_alert = {
        "machine_name": "TEST-NOTIFICATION",
        "source_ip": "192.0.2.20",
        "dest_ip": "192.0.2.2",
        "alert": "Test Akwaba Shield notification channel",
        "gravity": "Critique",
        "should_isolate": False,
    }
    sample_analysis = {
        "decide": {"gravity": "Critique", "isolate": False, "justification": "Test manuel du canal de notification."},
        "playbook": {"diagnostic": "Message de test généré depuis le dashboard.", "etapes": ["Vérifier la réception.", "Confirmer les destinataires configurés."]},
    }
    results = {}
    if channel in {"all", "email"}:
        results["email"] = email_notifier.send_alert(sample_alert, sample_analysis)
    if channel in {"all", "sms"}:
        results["sms"] = sms_notifier.send_alert(sample_alert, "Critique")
    return jsonify({"channel": channel, "results": results, "notifications_enabled": NOTIFICATIONS_ENABLED})


def _tcp_status(name: str, host: str, port: int, timeout: float = 1.0) -> dict:
    started = time.perf_counter()
    if not host:
        return {"name": name, "status": "not_configured", "connected": False, "host": host, "port": port,
                "latency_ms": None, "last_error": "host not configured"}
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency_ms = int((time.perf_counter() - started) * 1000)
            return {"name": name, "status": "connected", "connected": True, "host": host, "port": port,
                    "latency_ms": latency_ms, "last_error": ""}
    except Exception as exc:
        return {"name": name, "status": "disconnected", "connected": False, "host": host, "port": port,
                "latency_ms": None, "last_error": str(exc)}
def _ollama_status() -> dict:
    started = time.perf_counter()
    try:
        response = requests.get(f"{OLLAMA_URL.rstrip('/')}/api/tags", timeout=1.5)
        latency_ms = int((time.perf_counter() - started) * 1000)
        if response.ok:
            models = [item.get("name") for item in response.json().get("models", []) if item.get("name")]
            return {"name": "Ollama / LLM", "status": "connected", "connected": True, "url": OLLAMA_URL,
                    "model": LLM_MODEL, "models": models[:8], "latency_ms": latency_ms, "last_error": ""}
        return {"name": "Ollama / LLM", "status": "error", "connected": False, "url": OLLAMA_URL,
                "model": LLM_MODEL, "models": [], "latency_ms": latency_ms, "last_error": f"HTTP {response.status_code}"}
    except Exception as exc:
        return {"name": "Ollama / LLM", "status": "disconnected", "connected": False, "url": OLLAMA_URL,
                "model": LLM_MODEL, "models": [], "latency_ms": None, "last_error": str(exc)}


def _database_status() -> dict:
    started = time.perf_counter()
    try:
        db.session.execute(text("SELECT 1"))
        latency_ms = int((time.perf_counter() - started) * 1000)
        return {"name": "SQLite SOC DB", "status": "connected", "connected": True, "latency_ms": latency_ms, "last_error": ""}
    except Exception as exc:
        return {"name": "SQLite SOC DB", "status": "error", "connected": False, "latency_ms": None, "last_error": str(exc)}


def _export_history_to_elastic() -> dict:
    counts = {"alerts": 0, "incidents": 0, "isolations": 0, "errors": 0}
    for alert in Alert.query.order_by(Alert.id.asc()).all():
        if elastic_exporter.export_alert(alert.to_dict()):
            counts["alerts"] += 1
        else:
            counts["errors"] += 1
    for incident in Incident.query.order_by(Incident.id.asc()).all():
        if elastic_exporter.export_incident(incident.to_dict()):
            counts["incidents"] += 1
        else:
            counts["errors"] += 1
    for event in IsolationEvent.query.order_by(IsolationEvent.id.asc()).all():
        if elastic_exporter.export_isolation(event.to_dict()):
            counts["isolations"] += 1
        else:
            counts["errors"] += 1
    return counts


def _elastic_period_range(period: str) -> dict:
    if period == "all":
        return {"match_all": {}}
    hours = {"24h": 24, "7d": 168, "30d": 720}.get(period, 24)
    return {"range": {"@timestamp": {"gte": f"now-{hours}h", "lte": "now"}}}


def _terms_buckets(response: dict, name: str) -> list[dict]:
    buckets = response.get("aggregations", {}).get(name, {}).get("buckets", [])
    return [{"value": item.get("key") or "—", "count": item.get("doc_count", 0)} for item in buckets]


def _histogram_buckets(response: dict, name: str) -> list[dict]:
    buckets = response.get("aggregations", {}).get(name, {}).get("buckets", [])
    return [{"ts": item.get("key_as_string"), "count": item.get("doc_count", 0)} for item in buckets]


@app.route("/api/elastic/stats")
@login_required
def elastic_stats():
    period = request.args.get("period", "24h")
    query = _elastic_period_range(period)
    interval = "1h" if period == "24h" else "1d"
    alert_body = {
        "size": 0,
        "query": query,
        "aggs": {
            "timeline": {"date_histogram": {"field": "@timestamp", "calendar_interval": interval, "min_doc_count": 0}},
            "top_sources": {"terms": {"field": "source_ip.keyword", "size": 10, "missing": "—"}},
            "top_signatures": {"terms": {"field": "alert.keyword", "size": 10, "missing": "—"}},
            "gravity": {"terms": {"field": "gravity.keyword", "size": 10, "missing": "—"}},
            "isolated": {"terms": {"field": "isolated", "size": 2}},
            "avg_priority": {"avg": {"field": "priority_score"}},
            "max_priority": {"max": {"field": "priority_score"}},
        },
    }
    incident_body = {
        "size": 0,
        "query": query,
        "aggs": {"status": {"terms": {"field": "status.keyword", "size": 10, "missing": "—"}}},
    }
    isolation_body = {
        "size": 0,
        "query": query,
        "aggs": {
            "actions": {"terms": {"field": "action.keyword", "size": 10, "missing": "—"}},
            "statuses": {"terms": {"field": "status.keyword", "size": 10, "missing": "—"}},
        },
    }
    alerts = elastic_exporter.search("alerts", alert_body)
    incidents = elastic_exporter.search("incidents", incident_body)
    isolations = elastic_exporter.search("isolations", isolation_body)
    return jsonify({
        "period": period,
        "alerts_total": alerts.get("hits", {}).get("total", {}).get("value", 0),
        "incidents_total": incidents.get("hits", {}).get("total", {}).get("value", 0),
        "isolations_total": isolations.get("hits", {}).get("total", {}).get("value", 0),
        "avg_priority": round(alerts.get("aggregations", {}).get("avg_priority", {}).get("value") or 0, 1),
        "max_priority": int(alerts.get("aggregations", {}).get("max_priority", {}).get("value") or 0),
        "timeline": _histogram_buckets(alerts, "timeline"),
        "top_sources": _terms_buckets(alerts, "top_sources"),
        "top_signatures": _terms_buckets(alerts, "top_signatures"),
        "gravity": _terms_buckets(alerts, "gravity"),
        "isolated": _terms_buckets(alerts, "isolated"),
        "incident_status": _terms_buckets(incidents, "status"),
        "isolation_actions": _terms_buckets(isolations, "actions"),
        "isolation_statuses": _terms_buckets(isolations, "statuses"),
        "last_error": elastic_exporter.last_error,
    })


@app.route("/api/elastic/status")
@login_required
def elastic_status():
    status = elastic_exporter.status()
    return jsonify({"status": status, "indices": elastic_exporter.list_indices(), "links": {
        "kibana": status.get("kibana_url"),
        "alerts": elastic_exporter.discover_url("alerts"),
        "incidents": elastic_exporter.discover_url("incidents"),
        "isolations": elastic_exporter.discover_url("isolations"),
    }})


@app.route("/api/elastic/resync", methods=["POST"])
@role_required("super_admin")
def elastic_resync():
    if not elastic_exporter.configured:
        return jsonify({"error": "Elasticsearch non configure ou desactive.", "status": elastic_exporter.status()}), 400
    counts = _export_history_to_elastic()
    return jsonify({"ok": counts["errors"] == 0, "counts": counts, "status": elastic_exporter.status()})


@app.route("/api/elastic/alerts/<int:alert_id>/link")
@login_required
def elastic_alert_link(alert_id):
    alert = _user_query(Alert, request.current_user).filter_by(id=alert_id).first_or_404()
    parts = []
    if alert.source_ip:
        parts.append(f'source_ip : "{alert.source_ip}"')
    if alert.alert_msg:
        parts.append(f'alert : "{alert.alert_msg.replace(chr(34), "")}"')
    query = " and ".join(parts)
    return jsonify({"url": elastic_exporter.discover_url("alerts", query=query), "query": query})


@app.route("/api/elastic/dashboard-spec")
@login_required
def elastic_dashboard_spec():
    prefix = elastic_exporter.index_prefix
    return jsonify({
        "title": "Akwaba Shield - SOC Overview",
        "data_views": [f"{prefix}-alerts-*", f"{prefix}-incidents-*", f"{prefix}-isolations-*"],
        "timestamp_field": "@timestamp",
        "visualizations": [
            {"name": "Alertes par heure", "index": f"{prefix}-alerts-*", "type": "bar", "x": "@timestamp", "y": "count"},
            {"name": "Top IP sources", "index": f"{prefix}-alerts-*", "type": "terms", "field": "source_ip"},
            {"name": "Top signatures", "index": f"{prefix}-alerts-*", "type": "terms", "field": "alert"},
            {"name": "Repartition gravite", "index": f"{prefix}-alerts-*", "type": "donut", "field": "gravity"},
            {"name": "Incidents par statut", "index": f"{prefix}-incidents-*", "type": "terms", "field": "status"},
            {"name": "Actions de quarantaine", "index": f"{prefix}-isolations-*", "type": "timeline", "fields": ["ip", "action", "status", "actor"]},
        ],
    })


@app.route("/api/health")
@login_required
def health():
    suricata_status = collector.status()
    quarantine = collector.decision_engine.quarantine
    q_status = quarantine.status([])
    pfsense_tcp = _tcp_status("pfSense FauxAPI", q_status.get("host", ""), 443)
    q_label = "simulation" if q_status["simulation"] else "connected" if pfsense_tcp["connected"] and q_status["configured"] else "configured_unreachable" if q_status["configured"] else "not_configured"
    email_status = email_notifier.status()
    sms_status = sms_notifier.status()
    elastic_status = elastic_exporter.status()
    connectors = {
        "suricata": suricata_status,
        "quarantine": {**q_status, **pfsense_tcp, "name": "pfSense FauxAPI", "status": q_label, "connected": bool(q_status["simulation"] or pfsense_tcp["connected"])},
        "ollama": _ollama_status(),
        "database": _database_status(),
        "email": {"name": "Email notifier", "status": "configured" if email_status.get("configured") else "not_configured", "connected": bool(email_status.get("configured")), **email_status},
        "sms": {"name": "SMS notifier", "status": "configured" if sms_status.get("configured") else "not_configured", "connected": bool(sms_status.get("configured")), **sms_status},
        "elastic": elastic_status,
    }
    return jsonify({"suricata": suricata_status["status"], "quarantine": q_label, "quarantine_status": q_status,
                    "llm": connectors["ollama"]["status"], "connectors": connectors,
                    "checked_at": datetime.utcnow().isoformat()})

@app.route("/api/simulate-alert", methods=["POST"])
@login_required
def simulate_alert():
    alert = collector.simulate_alert()
    analyze_collected_alert(alert, use_llm=False)
    save_collected_alert(alert, build_alert_hash(alert), request.current_user.get("tenant_id") or 1)
    return jsonify({"status": "success"})



@app.route("/api/report", methods=["POST"])
@login_required
def generate_report():
    from reports.pdf_generator import PDFGenerator
    requested_period = request.args.get("period")
    if not requested_period and request.is_json and request.json:
        requested_period = request.json.get("period")
    period, cfg = _period_config(requested_period or "24h", "24h")
    since = datetime.utcnow() - timedelta(hours=cfg["hours"])
    alerts = (_user_query(Alert, request.current_user)
              .filter(Alert.last_seen >= since)
              .order_by(Alert.priority_score.desc(), Alert.last_seen.desc())
              .limit(500)
              .all())
    filepath = PDFGenerator().generate_daily_report([a.to_dict() for a in alerts], period_label=cfg["label"], period_key=period)
    download_name = f"AKWABA_SHIELD_{cfg['filename']}_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf"
    return send_file(filepath, as_attachment=True, download_name=download_name)


@app.route("/api/stats/hourly")
@login_required
def stats_hourly():
    user, period, now = request.current_user, request.args.get("period", "24h"), datetime.utcnow()
    hours = {"24h": 24, "7d": 168, "30d": 720, "all": 87600}.get(period, 24)
    alerts = _user_query(Alert, user).filter(Alert.last_seen >= now - timedelta(hours=hours)).all()
    if period == "24h":
        labels = [(now - timedelta(hours=i)).strftime("%H:00") for i in range(23, -1, -1)]
        buckets = {label: 0 for label in labels}
        for alert in alerts: buckets[alert.last_seen.strftime("%H:00")] = buckets.get(alert.last_seen.strftime("%H:00"), 0) + (alert.occurrence_count or 1)
    else:
        days = 7 if period == "7d" else 30 if period == "30d" else max(1, min(hours // 24, 365))
        labels = [(now - timedelta(days=i)).strftime("%d/%m") for i in range(days - 1, -1, -1)]
        buckets = {label: 0 for label in labels}
        for alert in alerts: buckets[alert.last_seen.strftime("%d/%m")] = buckets.get(alert.last_seen.strftime("%d/%m"), 0) + (alert.occurrence_count or 1)
    gravity = {name: sum((a.occurrence_count or 1) for a in alerts if a.gravity == name) for name in ("Critique", "Élevé", "Moyen", "Faible")}
    return jsonify({"hourly": {"labels": labels, "values": [buckets[x] for x in labels]}, "gravity": gravity,
                    "total": sum(a.occurrence_count or 1 for a in alerts), "isolated": sum(1 for a in alerts if a.isolated), "period": period})


if __name__ == "__main__":
    start_background_collector()
    app.run(host="127.0.0.1", port=5000, debug=False)




