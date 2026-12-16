"""Initialisation interactive d'une base de laboratoire vide."""
from getpass import getpass
from dashboard.app import app
from dashboard.auth_routes import _valid_password
from database.db import db
from database.models import Tenant, User


def bootstrap():
    with app.app_context():
        if User.query.first() or Tenant.query.first():
            raise SystemExit("Base déjà initialisée. Aucune modification.")
        email = input("Adresse e-mail du premier compte : ").strip().lower()
        if email.count("@") != 1 or not all(email.split("@")):
            raise SystemExit("Adresse invalide.")
        password = getpass("Mot de passe (12 caractères, majuscule, minuscule, chiffre) : ")
        if not _valid_password(password) or password != getpass("Confirmation : "):
            raise SystemExit("Mot de passe invalide ou confirmation différente.")
        tenant = Tenant(id=1, name="Laboratoire", slug="lab")
        user = User(email=email, full_name="Administrateur", role="super_admin",
                    tenant_id=None, is_active=True)
        user.set_password(password)
        db.session.add_all([tenant, user])
        db.session.commit()


if __name__ == "__main__":
    bootstrap()
