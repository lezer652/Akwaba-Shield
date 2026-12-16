import re
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime

from flask import Blueprint, jsonify, make_response, render_template, request

from config.logging import logger
from config.settings import COOKIE_SECURE, LOGIN_RATE_LIMIT_ATTEMPTS, LOGIN_RATE_LIMIT_WINDOW_SECONDS
from dashboard.auth import generate_token, login_required, role_required
from database.db import db, commit_with_retry
from database.models import AuditLog, User

auth_bp = Blueprint("auth", __name__)
_attempts = defaultdict(deque)


def _audit(event, user=None, details=""):
    db.session.add(AuditLog(tenant_id=getattr(user, "tenant_id", None), user_id=getattr(user, "id", None), event=event,
                            details=details[:1000], remote_addr=request.remote_addr))


def _too_many_attempts(ip: str) -> bool:
    now = time.monotonic()
    attempts = _attempts[ip]
    while attempts and attempts[0] <= now - LOGIN_RATE_LIMIT_WINDOW_SECONDS:
        attempts.popleft()
    if len(attempts) >= LOGIN_RATE_LIMIT_ATTEMPTS:
        return True
    attempts.append(now)
    return False


def _valid_password(password: str) -> bool:
    return len(password) >= 12 and bool(re.search(r"[a-z]", password)) and bool(re.search(r"[A-Z]", password)) and bool(re.search(r"\d", password))


@auth_bp.route("/login")
def login_page():
    return render_template("login.html")


@auth_bp.route("/api/auth/login", methods=["POST"])
def login():
    if _too_many_attempts(request.remote_addr or "unknown"):
        logger.warning("Rate limited login ip=%s", request.remote_addr)
        return jsonify({"error": "Trop de tentatives; réessayez plus tard."}), 429
    data = request.get_json(silent=True) or {}
    email, password = data.get("email", "").strip().lower(), data.get("password", "")
    user = User.query.filter_by(email=email, is_active=True).first()
    if not user or not user.check_password(password):
        _audit("login_failed", details=f"email={email}")
        commit_with_retry()
        return jsonify({"error": "Email ou mot de passe incorrect"}), 401
    user.last_login = datetime.utcnow()
    _audit("login_success", user)
    commit_with_retry()
    token = generate_token(user)
    response = make_response(jsonify({"success": True, "user": user.to_dict(), "token": token}))
    response.set_cookie("token", token, httponly=True, secure=COOKIE_SECURE, samesite="Lax", max_age=8 * 3600)
    return response


@auth_bp.route("/api/auth/logout", methods=["POST"])
def logout():
    response = make_response(jsonify({"success": True}))
    response.delete_cookie("token", secure=COOKIE_SECURE, samesite="Lax")
    return response






@auth_bp.route("/api/auth/me")
@login_required
def me():
    return jsonify(request.current_user)

