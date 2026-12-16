import secrets
from datetime import datetime, timedelta
from functools import wraps

import jwt
from flask import jsonify, request

from config.settings import SECRET_KEY

# An ephemeral key avoids an insecure hard-coded fallback; production must provide SECRET_KEY.
_JWT_SECRET = SECRET_KEY or secrets.token_urlsafe(48)


def generate_token(user) -> str:
    return jwt.encode({"user_id": user.id, "email": user.email, "role": user.role,
                       "tenant_id": user.tenant_id, "exp": datetime.utcnow() + timedelta(hours=8)}, _JWT_SECRET, algorithm="HS256")


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, _JWT_SECRET, algorithms=["HS256"])
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get("token") or request.headers.get("Authorization", "").removeprefix("Bearer ")
        payload = decode_token(token) if token else None
        if not payload:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Non authentifié"}), 401
            from flask import redirect
            return redirect("/login")
        request.current_user = payload
        return f(*args, **kwargs)
    return decorated


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        @login_required
        def decorated(*args, **kwargs):
            if request.current_user.get("role") not in roles:
                return jsonify({"error": "Accès refusé"}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator
