import time

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event, inspect, text
from sqlalchemy.exc import OperationalError

from config.logging import logger

db = SQLAlchemy()

# Lightweight migrations keep existing demo SQLite databases usable without Alembic.
_SQLITE_COLUMNS = {
    "alerts": {
        "dest_ip": "VARCHAR(50)", "signature_id": "VARCHAR(80)", "flow_id": "VARCHAR(80)",
        "priority_score": "INTEGER DEFAULT 0", "business_impact": "VARCHAR(20) DEFAULT 'normal'",
        "occurrence_count": "INTEGER DEFAULT 1", "first_seen": "DATETIME", "last_seen": "DATETIME", "viewed_at": "DATETIME",
    },
    "incidents": {
        "assigned_user_id": "INTEGER", "title": "VARCHAR(200)", "priority_score": "INTEGER DEFAULT 0",
        "evidence_json": "TEXT DEFAULT '[]'",
    },
}


def commit_with_retry(attempts: int = 3) -> None:
    """Serialize short SQLite writes during concurrent collector/dashboard activity."""
    for attempt in range(attempts):
        try:
            db.session.commit()
            return
        except OperationalError as exc:
            db.session.rollback()
            if "database is locked" not in str(exc).lower() or attempt == attempts - 1:
                raise
            delay = 0.25 * (2 ** attempt)
            logger.warning("SQLite locked; retrying write in %.2fs", delay)
            time.sleep(delay)


def _migrate_sqlite():
    inspector = inspect(db.engine)
    for table, additions in _SQLITE_COLUMNS.items():
        if table not in inspector.get_table_names():
            continue
        present = {column["name"] for column in inspector.get_columns(table)}
        for name, definition in additions.items():
            if name not in present:
                db.session.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {definition}"))
                logger.info("Database migration added %s.%s", table, name)
    if "alerts" in inspector.get_table_names():
        db.session.execute(text("UPDATE alerts SET last_seen = timestamp WHERE last_seen IS NULL AND timestamp IS NOT NULL"))
        db.session.execute(text("UPDATE alerts SET first_seen = timestamp WHERE first_seen IS NULL AND timestamp IS NOT NULL"))
        db.session.execute(text("UPDATE alerts SET occurrence_count = 1 WHERE occurrence_count IS NULL"))
    commit_with_retry()


def init_db(app):
    import os
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    db_path = os.path.join(base_dir, "data", "rssi.db")
    app.config.setdefault("SQLALCHEMY_DATABASE_URI", f"sqlite:///{db_path}")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"connect_args": {"timeout": 30, "check_same_thread": False}}
    db.init_app(app)
    with app.app_context():
        @event.listens_for(db.engine, "connect")
        def _configure_sqlite(dbapi_connection, _):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA busy_timeout = 30000")
            cursor.execute("PRAGMA journal_mode = WAL")
            cursor.execute("PRAGMA synchronous = NORMAL")
            cursor.close()

        from database import models  # noqa: F401
        db.create_all()
        _migrate_sqlite()
        logger.info("Database initialized with WAL and 30s busy timeout")
