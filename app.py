
from flask import (
    Flask,
    flash,
    g,
    has_request_context,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
import csv
import hashlib
import io
import json
import logging
import math
from contextlib import closing
from io import BytesIO
import ipaddress
import sqlite3
import subprocess
import platform
from pathlib import Path
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape
import secrets
import hmac
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from contextvars import ContextVar

import os
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from alertes_externes import destinataires_configures
from netwatch_services import decouvrir_hotes, valider_plage_privee
from reporting import calculer_indicateurs, creer_rapport_excel
from prediction import prevoir_saturation
from sondes_hybrides import TYPES_SONDES, sonder_service, valider_sonde

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

app = Flask(__name__)
LOGGER = logging.getLogger("netwatch.app")

app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_COOKIE_SECURE") == "1"
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "supervision.db"
TENANT_CATALOG_PATH = BASE_DIR / "data" / "netwatch_catalog.db"
TENANT_DATA_DIR = BASE_DIR / "data" / "tenants"
TENANT_DEFAULT_SLUG = "netwatch"
TENANT_DB_OVERRIDE = ContextVar("netwatch_tenant_db_path", default=None)
TENANT_SLUG_OVERRIDE = ContextVar("netwatch_tenant_slug", default=None)
SKIP_DB_AUTO_INITIALIZATION = ContextVar(
    "netwatch_skip_db_auto_initialization",
    default=False,
)
CATALOG_INITIALIZATION_LOCK = threading.Lock()
CATALOG_INITIALIZED_PATH = None
STATUT_RESOLU = "Résolu"
STATUT_EN_PANNE = "En panne"
SQL_WHERE = " WHERE "
SQL_AND = " AND "
SQL_STATUT = "statut = ?"
MESSAGE_EQUIPEMENT_ABSENT = "Équipement introuvable."
PRIORITES_INCIDENT = ("Critique", "Élevée", "Moyenne", "Faible")
EXTENSIONS_PIECES_JOINTES = {"csv", "jpeg", "jpg", "log", "pdf", "png", "txt"}
TENTATIVES_AUTH_MAX = 5
FENETRE_TENTATIVES_AUTH = timedelta(minutes=15)
DUREE_BLOCAGE_AUTH = timedelta(minutes=15)
TYPES_EQUIPEMENTS = ("Routeur", "Switch", "PC", "Serveur", "Autre")
TYPES_LIAISONS = ("Ethernet", "Fibre", "VPN", "Wi-Fi", "Autre")
LIMITE_REQUETES_API_PAR_MINUTE = 120
METRIQUES_AGENT = {
    "cpu_percent": (0.0, 100.0),
    "memory_percent": (0.0, 100.0),
    "disk_percent": (0.0, 100.0),
    "latency_ms": (0.0, 86_400_000.0),
}
VLANS_AUTORISES = (
    "Réseau",
    "VLAN 10",
    "VLAN 20",
    "VLAN 30",
    "VLAN 40",
    "VLAN 50",
)

EQUIPEMENTS_INITIAUX = [
    ("R1", "Routeur", "192.168.10.1", "Réseau"),
    ("Switch0", "Switch", "192.168.10.2", "Réseau"),
    ("PC 1 - Direction", "PC", "192.168.10.10", "VLAN 10"),
    ("PC 2 - Direction", "PC", "192.168.10.2", "VLAN 10"),
    ("PC 3 - Direction", "PC", "192.168.10.3", "VLAN 10"),
    ("PC 4 - Direction", "PC", "192.168.10.13", "VLAN 10"),
    ("PC 1 - RH", "PC", "192.168.30.5", "VLAN 30"),
    ("PC 2 - RH", "PC", "192.168.30.6", "VLAN 30"),
    ("PC 3 - RH", "PC", "192.168.30.7", "VLAN 30"),
    ("PC 4 - RH", "PC", "192.168.30.8", "VLAN 30"),
    ("PC 1 - Informatique", "PC", "192.168.40.10", "VLAN 40"),
    ("PC 2 - Informatique", "PC", "192.168.40.11", "VLAN 40"),
    ("PC 3 - Informatique", "PC", "192.168.40.12", "VLAN 40"),
    ("PC 1 - Comptabilité", "PC", "192.168.20.10", "VLAN 20"),
    ("PC 2 - Comptabilité", "PC", "192.168.20.11", "VLAN 20"),
    ("PC 3 - Comptabilité", "PC", "192.168.20.12", "VLAN 20"),
    ("PC 4 - Comptabilité", "PC", "192.168.20.13", "VLAN 20"),
    ("PC 5 - Comptabilité", "PC", "192.168.20.14", "VLAN 20"),
    ("PC 6 - Comptabilité", "PC", "192.168.20.15", "VLAN 20"),
    ("PC 7 - Comptabilité", "PC", "192.168.20.16", "VLAN 20"),
    ("PC 8 - Comptabilité", "PC", "192.168.20.17", "VLAN 20"),
    ("Serveur 0", "Serveur", "192.168.50.10", "VLAN 50"),
    ("Serveur 1", "Serveur", "192.168.50.11", "VLAN 50"),
]


INITIALISATION_DB_EN_COURS = False


class ConnexionSQLite(sqlite3.Connection):
    def __exit__(self, type_erreur, erreur, trace):
        try:
            return super().__exit__(type_erreur, erreur, trace)
        finally:
            self.close()


def chemin_db_actuel():
    chemin_force = TENANT_DB_OVERRIDE.get()
    if chemin_force is not None:
        return Path(chemin_force)

    try:
        from flask import g, has_request_context

        if has_request_context():
            return Path(g.get("tenant_db_path", DB_PATH))
    except RuntimeError:
        pass

    return Path(DB_PATH)


def _schema_db_est_initialise(chemin_db=None):
    chemin_db = Path(chemin_db or chemin_db_actuel())
    try:
        with closing(sqlite3.connect(chemin_db)) as probe:
            resultat = probe.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'equipements'"
            ).fetchone()
            return resultat is not None
    except sqlite3.DatabaseError:
        return False


def connecter_db():
    global INITIALISATION_DB_EN_COURS

    chemin_db = chemin_db_actuel()
    chemin_db.parent.mkdir(parents=True, exist_ok=True)
    if not chemin_db.exists():
        chemin_db.touch()

    if (
        not INITIALISATION_DB_EN_COURS
        and not SKIP_DB_AUTO_INITIALIZATION.get()
        and not _schema_db_est_initialise(chemin_db)
    ):
        INITIALISATION_DB_EN_COURS = True
        try:
            initialiser_db(
                charger_donnees_demo=(chemin_db == Path(DB_PATH))
            )
        finally:
            INITIALISATION_DB_EN_COURS = False

    connexion = sqlite3.connect(chemin_db, factory=ConnexionSQLite)
    connexion.row_factory = sqlite3.Row
    connexion.execute("PRAGMA foreign_keys = ON")
    return connexion


@contextmanager
def contexte_base_tenant(chemin_db, slug=None):
    jeton = TENANT_DB_OVERRIDE.set(Path(chemin_db))
    jeton_slug = TENANT_SLUG_OVERRIDE.set(slug)
    try:
        yield
    finally:
        TENANT_DB_OVERRIDE.reset(jeton)
        TENANT_SLUG_OVERRIDE.reset(jeton_slug)


def slug_tenant_actuel():
    slug = TENANT_SLUG_OVERRIDE.get()
    if slug:
        return slug
    if has_request_context():
        tenant = getattr(g, "tenant", None)
        if tenant is not None:
            return tenant["slug"]
    return TENANT_DEFAULT_SLUG


def connecter_catalogue():
    TENANT_CATALOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    connexion = sqlite3.connect(TENANT_CATALOG_PATH, timeout=30)
    connexion.row_factory = sqlite3.Row
    connexion.execute("PRAGMA foreign_keys = ON")
    return connexion


def initialiser_catalogue():
    global CATALOG_INITIALIZED_PATH
    chemin_catalogue = Path(TENANT_CATALOG_PATH)
    if CATALOG_INITIALIZED_PATH == chemin_catalogue and chemin_catalogue.is_file():
        return

    with CATALOG_INITIALIZATION_LOCK:
        if CATALOG_INITIALIZED_PATH == chemin_catalogue and chemin_catalogue.is_file():
            return

        with closing(connecter_catalogue()) as catalogue:
            with catalogue:
                catalogue.execute("""
                    CREATE TABLE IF NOT EXISTS entreprises (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        slug TEXT NOT NULL UNIQUE,
                        nom TEXT NOT NULL,
                        fichier_db TEXT NOT NULL UNIQUE,
                        actif INTEGER NOT NULL DEFAULT 1,
                        date_creation TEXT NOT NULL
                    )
                """)
                catalogue.execute("""
                    CREATE TABLE IF NOT EXISTS administrateurs_plateforme (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        nom_utilisateur TEXT NOT NULL UNIQUE,
                        mot_de_passe_hash TEXT NOT NULL,
                        actif INTEGER NOT NULL DEFAULT 1,
                        derniere_connexion TEXT,
                        must_change_password INTEGER NOT NULL DEFAULT 0
                    )
                """)
                catalogue.execute("""
                    CREATE TABLE IF NOT EXISTS tentatives_auth_plateforme (
                        nom_utilisateur TEXT NOT NULL,
                        adresse_ip TEXT NOT NULL,
                        echecs INTEGER NOT NULL DEFAULT 0,
                        fenetre_debut TEXT NOT NULL,
                        bloque_jusqua TEXT,
                        PRIMARY KEY (nom_utilisateur, adresse_ip)
                    )
                """)
                catalogue.execute("""
                    CREATE TABLE IF NOT EXISTS evenements_securite_plateforme (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        entreprise_slug TEXT NOT NULL DEFAULT '',
                        nom_utilisateur TEXT NOT NULL DEFAULT '',
                        adresse_ip TEXT NOT NULL,
                        type_evenement TEXT NOT NULL,
                        severite TEXT NOT NULL,
                        details TEXT NOT NULL,
                        date_evenement TEXT NOT NULL
                    )
                """)
                colonnes_admin = {
                    colonne["name"]
                    for colonne in catalogue.execute(
                        "PRAGMA table_info(administrateurs_plateforme)"
                    ).fetchall()
                }
                if "must_change_password" not in colonnes_admin:
                    catalogue.execute(
                        """
                        ALTER TABLE administrateurs_plateforme
                        ADD COLUMN must_change_password
                        INTEGER NOT NULL DEFAULT 0
                        """
                    )
                catalogue.execute(
                    """
                    INSERT OR IGNORE INTO entreprises (
                        slug, nom, fichier_db, actif, date_creation
                    ) VALUES (?, ?, ?, 1, ?)
                    """,
                    (
                        TENANT_DEFAULT_SLUG,
                        "NetWatch",
                        DB_PATH.name,
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                )

                administrateurs = catalogue.execute(
                    "SELECT COUNT(*) FROM administrateurs_plateforme"
                ).fetchone()[0]
                if not administrateurs:
                    nom_super_admin = os.environ.get(
                        "NETWATCH_SUPERADMIN_USERNAME",
                        "superadmin",
                    ).strip()
                    if not re.fullmatch(r"[A-Za-z0-9._-]{3,50}", nom_super_admin):
                        raise ValueError(
                            "NETWATCH_SUPERADMIN_USERNAME doit contenir de 3 à 50 "
                            "caractères alphanumériques, point, tiret ou souligné."
                        )
                    mot_de_passe_super_admin = os.environ.get(
                        "NETWATCH_SUPERADMIN_PASSWORD"
                    )
                    if (
                        mot_de_passe_super_admin
                        and not mot_de_passe_valide(mot_de_passe_super_admin)
                    ):
                        raise ValueError(
                            "NETWATCH_SUPERADMIN_PASSWORD doit respecter la "
                            "politique de mot de passe NetWatch."
                        )
                    if not mot_de_passe_super_admin:
                        mot_de_passe_super_admin = generer_mot_de_passe_initial()
                        print(
                            "Compte Super Admin NetWatch initialisé. "
                            f"Identifiant : {nom_super_admin} | Mot de passe "
                            f"temporaire : {mot_de_passe_super_admin}"
                        )
                    catalogue.execute(
                        """
                        INSERT OR IGNORE INTO administrateurs_plateforme (
                            nom_utilisateur, mot_de_passe_hash, actif,
                            must_change_password
                        ) VALUES (?, ?, 1, ?)
                        """,
                        (
                            nom_super_admin,
                            generate_password_hash(mot_de_passe_super_admin),
                            int(not os.environ.get("NETWATCH_SUPERADMIN_PASSWORD")),
                        ),
                    )
        CATALOG_INITIALIZED_PATH = chemin_catalogue


def rechercher_tenant(slug=None, tenant_id=None):
    initialiser_catalogue()
    with closing(connecter_catalogue()) as catalogue:
        if tenant_id is not None:
            tenant = catalogue.execute(
                "SELECT * FROM entreprises WHERE id = ?",
                (tenant_id,),
            ).fetchone()
        else:
            tenant = catalogue.execute(
                "SELECT * FROM entreprises WHERE slug = ?",
                (slug or TENANT_DEFAULT_SLUG,),
            ).fetchone()
    return tenant


def tenants_actifs():
    initialiser_catalogue()
    with closing(connecter_catalogue()) as catalogue:
        return catalogue.execute(
            "SELECT * FROM entreprises WHERE actif = 1 ORDER BY id"
        ).fetchall()


def chemin_db_tenant(tenant):
    if tenant["slug"] == TENANT_DEFAULT_SLUG:
        return Path(DB_PATH)
    nom_fichier = tenant["fichier_db"]
    if not re.fullmatch(r"[a-f0-9]{32}\.db", nom_fichier):
        raise ValueError("Nom de base entreprise invalide dans le catalogue.")
    return TENANT_DATA_DIR / nom_fichier


def generer_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def mot_de_passe_valide(mot_de_passe):
    return (
        len(mot_de_passe) >= 12
        and any(caractere.islower() for caractere in mot_de_passe)
        and any(caractere.isupper() for caractere in mot_de_passe)
        and any(caractere.isdigit() for caractere in mot_de_passe)
        and any(not caractere.isalnum() for caractere in mot_de_passe)
    )


def generer_mot_de_passe_initial():
    groupes = (
        "abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "0123456789",
        "!@#$%^&*()-_=+",
    )
    mot_de_passe = [secrets.choice(groupe) for groupe in groupes]
    caracteres = "".join(groupes)
    mot_de_passe.extend(secrets.choice(caracteres) for _ in range(20))
    secrets.SystemRandom().shuffle(mot_de_passe)
    return "".join(mot_de_passe)


def initialiser_base_entreprise(chemin_db, nom_admin, nom_complet, mot_de_passe):
    chemin_db = Path(chemin_db)
    chemin_db.parent.mkdir(parents=True, exist_ok=True)
    with contexte_base_tenant(chemin_db):
        jeton = SKIP_DB_AUTO_INITIALIZATION.set(True)
        try:
            initialiser_db(
                creer_admin=False,
                charger_donnees_demo=False,
            )
            with closing(connecter_db()) as db:
                with db:
                    db.execute(
                        """
                        INSERT INTO utilisateurs (
                            nom_utilisateur,
                            nom_complet,
                            mot_de_passe_hash,
                            role,
                            actif,
                            must_change_password
                        ) VALUES (?, ?, ?, 'Admin', 1, 1)
                        """,
                        (
                            nom_admin,
                            nom_complet,
                            generate_password_hash(mot_de_passe),
                        ),
                    )
        finally:
            SKIP_DB_AUTO_INITIALIZATION.reset(jeton)


def _valider_tentative_auth(db, portee, nom_utilisateur, adresse_ip, maintenant):
    table = (
        "tentatives_auth"
        if portee == "entreprise"
        else "tentatives_auth_plateforme"
    )
    tentative = db.execute(
        f"""
        SELECT echecs, fenetre_debut, bloque_jusqua
        FROM {table}
        WHERE nom_utilisateur = ? AND adresse_ip = ?
        """,
        (nom_utilisateur, adresse_ip),
    ).fetchone()
    if tentative is None:
        return False

    try:
        blocage = (
            datetime.fromisoformat(tentative["bloque_jusqua"])
            if tentative["bloque_jusqua"]
            else None
        )
        debut_fenetre = datetime.fromisoformat(tentative["fenetre_debut"])
    except ValueError:
        blocage = None
        debut_fenetre = maintenant - FENETRE_TENTATIVES_AUTH

    if blocage is not None and blocage > maintenant:
        return True
    if debut_fenetre + FENETRE_TENTATIVES_AUTH <= maintenant:
        db.execute(
            f"""
            DELETE FROM {table}
            WHERE nom_utilisateur = ? AND adresse_ip = ?
            """,
            (nom_utilisateur, adresse_ip),
        )
        db.commit()
    return False


def _enregistrer_evenement_securite(
    db,
    portee,
    nom_utilisateur,
    adresse_ip,
    type_evenement,
    severite,
    details,
    tenant_slug="",
    maintenant=None,
):
    maintenant = maintenant or datetime.now()
    date_evenement = maintenant.strftime("%Y-%m-%d %H:%M:%S")
    if portee == "entreprise":
        db.execute(
            """
            INSERT INTO evenements_securite (
                nom_utilisateur, adresse_ip, type_evenement, severite,
                details, date_evenement
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                nom_utilisateur[:100],
                adresse_ip[:100],
                type_evenement[:100],
                severite[:20],
                details[:1000],
                date_evenement,
            ),
        )
    else:
        db.execute(
            """
            INSERT INTO evenements_securite_plateforme (
                entreprise_slug, nom_utilisateur, adresse_ip,
                type_evenement, severite, details, date_evenement
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_slug[:50],
                nom_utilisateur[:100],
                adresse_ip[:100],
                type_evenement[:100],
                severite[:20],
                details[:1000],
                date_evenement,
            ),
        )


def _enregistrer_echec_auth(
    db,
    portee,
    nom_utilisateur,
    adresse_ip,
    maintenant,
    tenant_slug="",
):
    table = (
        "tentatives_auth"
        if portee == "entreprise"
        else "tentatives_auth_plateforme"
    )
    tentative = db.execute(
        f"""
        SELECT echecs, fenetre_debut
        FROM {table}
        WHERE nom_utilisateur = ? AND adresse_ip = ?
        """,
        (nom_utilisateur, adresse_ip),
    ).fetchone()
    if tentative is None:
        echecs = 1
        debut_fenetre = maintenant
    else:
        try:
            debut_fenetre = datetime.fromisoformat(tentative["fenetre_debut"])
        except ValueError:
            debut_fenetre = maintenant - FENETRE_TENTATIVES_AUTH
        if debut_fenetre + FENETRE_TENTATIVES_AUTH <= maintenant:
            echecs = 1
            debut_fenetre = maintenant
        else:
            echecs = tentative["echecs"] + 1

    bloque_jusqua = (
        maintenant + DUREE_BLOCAGE_AUTH
        if echecs >= TENTATIVES_AUTH_MAX
        else None
    )
    with db:
        db.execute(
            f"""
            INSERT INTO {table} (
                nom_utilisateur, adresse_ip, echecs, fenetre_debut, bloque_jusqua
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (nom_utilisateur, adresse_ip) DO UPDATE SET
                echecs = excluded.echecs,
                fenetre_debut = excluded.fenetre_debut,
                bloque_jusqua = excluded.bloque_jusqua
            """,
            (
                nom_utilisateur,
                adresse_ip,
                echecs,
                debut_fenetre.strftime("%Y-%m-%d %H:%M:%S"),
                (
                    bloque_jusqua.strftime("%Y-%m-%d %H:%M:%S")
                    if bloque_jusqua
                    else None
                ),
            ),
        )
        _enregistrer_evenement_securite(
            db,
            portee,
            nom_utilisateur,
            adresse_ip,
            "Blocage temporaire" if bloque_jusqua else "Échec de connexion",
            "Élevée" if bloque_jusqua else "Moyenne",
            (
                f"{echecs} échec(s) dans une fenêtre de "
                f"{int(FENETRE_TENTATIVES_AUTH.total_seconds() // 60)} minutes."
            ),
            tenant_slug=tenant_slug,
            maintenant=maintenant,
        )
    return bool(bloque_jusqua)


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": generer_csrf_token}


@app.context_processor
def inject_contexte_entreprise():
    return {
        "entreprise_courante": getattr(g, "tenant", None)
        if has_request_context()
        else None
    }


def utilisateur_connecte():
    user_id = session.get("user_id")
    if not user_id:
        return None

    with closing(connecter_db()) as db:
        return db.execute(
            "SELECT * FROM utilisateurs WHERE id = ? AND actif = 1",
            (user_id,),
        ).fetchone()


def autorise_roles(*roles):
    utilisateur = utilisateur_connecte()
    if utilisateur is None:
        return False
    return utilisateur["role"] in roles


@app.before_request
def charger_contexte_entreprise():
    initialiser_catalogue()

    if request.endpoint in {
        "api_v1_equipements",
        "api_v1_mesures",
        "webhook_telegram",
    }:
        tenant_slug = (request.view_args or {}).get("tenant_slug", "")
        tenant = rechercher_tenant(slug=tenant_slug)
        if tenant is None or not tenant["actif"]:
            return jsonify({"erreur": "Espace entreprise introuvable."}), 404
        g.tenant = tenant
        g.tenant_db_path = chemin_db_tenant(tenant)
        return None

    if session.get("platform_user_id"):
        with closing(connecter_catalogue()) as catalogue:
            administrateur = catalogue.execute(
                """
                SELECT id, nom_utilisateur, actif, must_change_password
                FROM administrateurs_plateforme
                WHERE id = ? AND actif = 1
                """,
                (session["platform_user_id"],),
            ).fetchone()
        if administrateur is None:
            session.clear()
        else:
            g.platform_user = administrateur
            if (
                administrateur["must_change_password"]
                and request.endpoint not in {
                    "changer_mot_de_passe_plateforme",
                    "logout",
                }
            ):
                return redirect(url_for("changer_mot_de_passe_plateforme"))
            return None

    tenant_id = session.get("tenant_id")
    if tenant_id is None and session.get("user_id"):
        tenant = rechercher_tenant(slug=TENANT_DEFAULT_SLUG)
    elif tenant_id is not None:
        tenant = rechercher_tenant(tenant_id=tenant_id)
    else:
        tenant = None

    if tenant is not None and tenant["actif"]:
        g.tenant = tenant
        g.tenant_db_path = chemin_db_tenant(tenant)
        session.setdefault("tenant_id", tenant["id"])
        session.setdefault("tenant_slug", tenant["slug"])
    elif tenant_id is not None or session.get("user_id"):
        session.clear()

    return None


@app.before_request
def proteger_formulaires():
    if (
        request.endpoint == "static"
        or request.endpoint == "api_sante"
        or request.endpoint in {
            "api_v1_equipements",
            "api_v1_mesures",
            "webhook_telegram",
        }
        or request.path.startswith("/static")
    ):
        return None

    if request.endpoint in {"login", "connexion_plateforme"}:
        if request.method == "POST":
            return verifier_csrf()
        return None

    endpoints_plateforme = {
        "gestion_entreprises",
        "modifier_statut_entreprise",
        "changer_mot_de_passe_plateforme",
        "securite_plateforme",
    }
    if session.get("platform_user_id"):
        if request.endpoint in endpoints_plateforme:
            if request.method == "POST":
                return verifier_csrf()
            return None
        if request.endpoint == "logout":
            return verifier_csrf() if request.method == "POST" else None
        return redirect(url_for("gestion_entreprises"))

    if request.endpoint in endpoints_plateforme:
        flash("Connectez-vous avec un compte Super Admin NetWatch.", "warning")
        return redirect(url_for("connexion_plateforme"))

    if request.endpoint == "logout" and request.method == "GET":
        return redirect(url_for("accueil"))

    utilisateur = utilisateur_connecte()
    if utilisateur is None:
        flash("Veuillez vous connecter pour accéder à NetWatch.", "warning")
        return redirect(url_for("login"))

    if (
        utilisateur["must_change_password"]
        and request.endpoint not in {"changer_mot_de_passe", "logout"}
    ):
        flash("Vous devez remplacer votre mot de passe avant de continuer.", "warning")
        return redirect(url_for("changer_mot_de_passe"))

    roles_admin = {
        "gestion_utilisateurs",
        "modifier_role_utilisateur",
        "modifier_statut_utilisateur",
        "journal_activites",
        "centre_securite",
        "acquitter_evenement_securite",
        "parametres_supervision",
        "creer_sauvegarde",
        "telecharger_sauvegarde",
        "restaurer_sauvegarde",
        "ajouter_equipement",
        "modifier_equipement",
        "supprimer_equipement",
        "decouvrir_equipements",
        "surveillances_hybrides",
        "surveillances_supprimer",
        "ajouter_liaison_topologie",
        "supprimer_liaison_topologie",
        "gestion_jetons_api",
        "revoquer_jeton_api",
    }
    roles_technicien = {
        "simuler_panne",
        "retablir_equipement",
        "test_detection",
        "test_retablissement",
        "verifier_reseau",
        "resoudre_incident",
        "assigner_technicien",
        "ajouter_intervention",
        "ajouter_commentaire_incident",
        "ajouter_piece_jointe_incident",
        "creer_maintenance",
        "modifier_statut_maintenance",
        "lire_notification",
    }
    if request.endpoint in roles_admin and utilisateur["role"] != "Admin":
        flash("Accès réservé au rôle Administrateur.", "warning")
        return redirect(url_for("accueil"))

    if request.endpoint in roles_technicien and utilisateur["role"] not in {"Admin", "Technicien"}:
        flash("Votre rôle ne permet pas cette opération.", "warning")
        return redirect(url_for("accueil"))

    if request.method == "POST":
        endpoints_post_autorises = roles_admin | roles_technicien | {
            "changer_mot_de_passe",
            "logout",
        }
        if request.endpoint not in endpoints_post_autorises:
            flash("Cette opération n'est pas autorisée.", "warning")
            return redirect(url_for("accueil"))
        return verifier_csrf()

    return None


def verifier_csrf():
    token_session = session.get("csrf_token")
    token_form = request.form.get("csrf_token", "")
    if not token_session or not token_form or not hmac.compare_digest(token_session, token_form):
        flash("Jeton CSRF invalide ou manquant. La requête a été refusée.", "warning")
        return redirect(request.referrer or url_for("accueil"))
    return None


def enregistrer_activite(
    type_evenement,
    message,
    details="",
    source="systeme",
    db=None,
):
    requete = """
        INSERT INTO journal_activites (
            type_evenement,
            message,
            details,
            source,
            date_evenement
        )
        VALUES (?, ?, ?, ?, ?)
    """
    valeurs = (
        type_evenement,
        message,
        details,
        source,
        datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
    )
    if db is not None:
        db.execute(requete, valeurs)
        return
    with connecter_db() as connexion:
        connexion.execute(requete, valeurs)


def get_parametre(cle, defaut=""):
    with connecter_db() as db:
        valeur = db.execute(
            "SELECT valeur FROM parametres_supervision WHERE cle = ?",
            (cle,),
        ).fetchone()
    return (valeur["valeur"] if valeur is not None else defaut)


def set_parametre(cle, valeur):
    with connecter_db() as db:
        db.execute(
            """
            INSERT INTO parametres_supervision (cle, valeur)
            VALUES (?, ?)
            ON CONFLICT(cle)
            DO UPDATE SET valeur = excluded.valeur
            """,
            (cle, str(valeur)),
        )


def dossier_sauvegardes_actuel():
    tenant = getattr(g, "tenant", None) if has_request_context() else None
    slug = tenant["slug"] if tenant is not None else TENANT_DEFAULT_SLUG
    dossier = BASE_DIR / "sauvegardes"
    if slug != TENANT_DEFAULT_SLUG:
        dossier = dossier / slug
    return dossier


def dossier_pieces_jointes_actuel():
    tenant = getattr(g, "tenant", None) if has_request_context() else None
    if tenant is None or tenant["slug"] == TENANT_DEFAULT_SLUG:
        return Path(DB_PATH).parent / "data" / "attachments" / TENANT_DEFAULT_SLUG
    chemin_base = chemin_db_tenant(tenant)
    return chemin_base.parent / f"{chemin_base.stem}_attachments"


@app.errorhandler(413)
def requete_trop_volumineuse(_erreur):
    flash("La pièce jointe dépasse la limite de 8 Mo.", "warning")
    return redirect(url_for("gestion_incidents"))


def initialiser_db(creer_admin=True, charger_donnees_demo=True):
    with connecter_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS equipements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nom TEXT UNIQUE NOT NULL,
                type TEXT NOT NULL,
                ip TEXT NOT NULL,
                vlan TEXT NOT NULL,
                statut TEXT NOT NULL DEFAULT 'Disponible',
                mode TEXT NOT NULL DEFAULT 'DEMO',
                derniere_verification TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS equipement_liaisons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                equipement_source_id INTEGER NOT NULL,
                equipement_destination_id INTEGER NOT NULL,
                type_liaison TEXT NOT NULL,
                etiquette TEXT NOT NULL DEFAULT '',
                capacite TEXT NOT NULL DEFAULT '',
                parent_id INTEGER,
                child_id INTEGER,
                cree_le TEXT NOT NULL,
                CHECK (equipement_source_id < equipement_destination_id),
                UNIQUE (equipement_source_id, equipement_destination_id),
                FOREIGN KEY (equipement_source_id)
                    REFERENCES equipements(id) ON DELETE CASCADE,
                FOREIGN KEY (equipement_destination_id)
                    REFERENCES equipements(id) ON DELETE CASCADE
            )
        """)
        colonnes_liaisons = {
            colonne["name"]
            for colonne in db.execute(
                "PRAGMA table_info(equipement_liaisons)"
            ).fetchall()
        }
        for colonne in ("parent_id", "child_id"):
            if colonne not in colonnes_liaisons:
                db.execute(
                    f"ALTER TABLE equipement_liaisons ADD COLUMN {colonne} INTEGER"
                )
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_equipement_liaisons_hierarchie
            ON equipement_liaisons (parent_id, child_id)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS api_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                libelle TEXT NOT NULL,
                prefixe TEXT NOT NULL UNIQUE,
                empreinte TEXT NOT NULL UNIQUE,
                cree_par INTEGER NOT NULL,
                cree_le TEXT NOT NULL,
                derniere_utilisation TEXT,
                revoque_le TEXT,
                FOREIGN KEY (cree_par) REFERENCES utilisateurs(id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS api_rate_limits (
                token_id INTEGER PRIMARY KEY,
                fenetre_debut INTEGER NOT NULL,
                nombre_requetes INTEGER NOT NULL,
                FOREIGN KEY (token_id) REFERENCES api_tokens(id) ON DELETE CASCADE
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS mesures_agents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                equipement_id INTEGER NOT NULL,
                api_token_id INTEGER NOT NULL,
                sample_id TEXT NOT NULL,
                collecte_le TEXT NOT NULL,
                recue_le TEXT NOT NULL,
                cpu_percent REAL,
                memory_percent REAL,
                disk_percent REAL,
                latency_ms REAL,
                FOREIGN KEY (equipement_id) REFERENCES equipements(id) ON DELETE CASCADE,
                FOREIGN KEY (api_token_id) REFERENCES api_tokens(id)
            )
        """)
        colonnes_mesures = {
            colonne["name"]
            for colonne in db.execute(
                "PRAGMA table_info(mesures_agents)"
            ).fetchall()
        }
        if "sample_id" not in colonnes_mesures:
            db.execute("ALTER TABLE mesures_agents ADD COLUMN sample_id TEXT")
        db.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_mesures_agents_token_sample
            ON mesures_agents (api_token_id, sample_id)
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_mesures_agents_equipement_date
            ON mesures_agents (equipement_id, collecte_le DESC)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS alertes_externes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                canal TEXT NOT NULL,
                destinataire TEXT NOT NULL,
                titre TEXT NOT NULL,
                message TEXT NOT NULL,
                statut TEXT NOT NULL DEFAULT 'pending',
                tentatives INTEGER NOT NULL DEFAULT 0,
                prochaine_tentative TEXT NOT NULL,
                dernier_erreur TEXT,
                cree_le TEXT NOT NULL,
                envoye_le TEXT
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_alertes_externes_a_traiter
            ON alertes_externes (statut, prochaine_tentative)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS services_surveillance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nom TEXT NOT NULL UNIQUE,
                type_sonde TEXT NOT NULL CHECK (type_sonde IN ('VPN', 'TLS', 'DNS')),
                cible TEXT NOT NULL,
                statut TEXT NOT NULL DEFAULT 'Inconnu',
                derniere_verification TEXT
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                equipement TEXT NOT NULL,
                message TEXT NOT NULL,
                niveau TEXT NOT NULL,
                date_creation TEXT NOT NULL,
                statut TEXT NOT NULL DEFAULT 'Ouvert'
            )
        """)

        colonnes_incidents = {
            colonne["name"]
            for colonne in db.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }
        if "technicien_assigne" not in colonnes_incidents:
            db.execute(
                "ALTER TABLE incidents ADD COLUMN technicien_assigne TEXT"
            )
        if "date_resolution" not in colonnes_incidents:
            db.execute(
                "ALTER TABLE incidents ADD COLUMN date_resolution TEXT"
            )
        priorite_ajoutee = "priorite" not in colonnes_incidents
        if priorite_ajoutee:
            db.execute(
                "ALTER TABLE incidents ADD COLUMN priorite TEXT NOT NULL "
                "DEFAULT 'Moyenne'"
            )

        if priorite_ajoutee:
            db.execute("""
                UPDATE incidents
                SET priorite = CASE niveau
                    WHEN 'Critique' THEN 'Critique'
                    WHEN 'Avertissement' THEN 'Moyenne'
                    WHEN 'Information' THEN 'Faible'
                    ELSE 'Moyenne'
                END
            """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS interventions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                technicien TEXT NOT NULL,
                commentaire TEXT NOT NULL,
                action_realisee TEXT NOT NULL,
                date_intervention TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_interventions_incident_date
            ON interventions (incident_id, id DESC)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS incident_commentaires (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                auteur TEXT NOT NULL,
                contenu TEXT NOT NULL,
                date_creation TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_commentaires_incident
            ON incident_commentaires (incident_id, id)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS incident_pieces_jointes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                nom_fichier TEXT NOT NULL,
                fichier_stocke TEXT NOT NULL,
                taille_octets INTEGER NOT NULL,
                ajoute_par TEXT NOT NULL,
                date_ajout TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS maintenances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                titre TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                commence_le TEXT NOT NULL,
                termine_le TEXT NOT NULL,
                statut TEXT NOT NULL DEFAULT 'Planifiée'
                    CHECK (statut IN (
                        'Planifiée', 'En cours', 'Terminée', 'Annulée'
                    )),
                responsable_id INTEGER,
                cree_par INTEGER,
                cree_le TEXT NOT NULL,
                FOREIGN KEY (responsable_id)
                    REFERENCES utilisateurs(id)
                    ON DELETE SET NULL,
                FOREIGN KEY (cree_par)
                    REFERENCES utilisateurs(id)
                    ON DELETE SET NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_maintenances_plage
            ON maintenances (statut, commence_le, termine_le)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS historique_supervision (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                equipement_id INTEGER,
                equipement_nom TEXT NOT NULL,
                adresse_ip TEXT NOT NULL,
                resultat TEXT NOT NULL,
                mode TEXT NOT NULL,
                detail TEXT,
                date_verification TEXT NOT NULL,
                FOREIGN KEY (equipement_id)
                    REFERENCES equipements(id)
                    ON DELETE SET NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS evenements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                equipement_id INTEGER,
                equipement_nom TEXT NOT NULL,
                type_evenement TEXT NOT NULL,
                description TEXT NOT NULL,
                date_evenement TEXT NOT NULL,
                FOREIGN KEY (equipement_id)
                    REFERENCES equipements(id)
                    ON DELETE SET NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                equipement_id INTEGER,
                equipement_nom TEXT NOT NULL,
                titre TEXT NOT NULL,
                message TEXT NOT NULL,
                niveau TEXT NOT NULL,
                date_creation TEXT NOT NULL,
                lu INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (equipement_id)
                    REFERENCES equipements(id)
                    ON DELETE SET NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS parametres_supervision (
                cle TEXT PRIMARY KEY,
                valeur TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS journal_activites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type_evenement TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT,
                source TEXT NOT NULL DEFAULT 'systeme',
                date_evenement TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS tentatives_auth (
                nom_utilisateur TEXT NOT NULL,
                adresse_ip TEXT NOT NULL,
                echecs INTEGER NOT NULL DEFAULT 0,
                fenetre_debut TEXT NOT NULL,
                bloque_jusqua TEXT,
                PRIMARY KEY (nom_utilisateur, adresse_ip)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS evenements_securite (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nom_utilisateur TEXT NOT NULL DEFAULT '',
                adresse_ip TEXT NOT NULL,
                type_evenement TEXT NOT NULL,
                severite TEXT NOT NULL,
                details TEXT NOT NULL,
                date_evenement TEXT NOT NULL,
                acquitte INTEGER NOT NULL DEFAULT 0,
                acquitte_par TEXT,
                acquitte_le TEXT
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_evenements_securite_date
            ON evenements_securite (acquitte, date_evenement DESC)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS utilisateurs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nom_utilisateur TEXT NOT NULL UNIQUE,
                nom_complet TEXT NOT NULL,
                mot_de_passe_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Consultation',
                actif INTEGER NOT NULL DEFAULT 1,
                derniere_connexion TEXT,
                must_change_password INTEGER NOT NULL DEFAULT 1
            )
        """)

        colonnes_utilisateurs = {
            colonne["name"]
            for colonne in db.execute("PRAGMA table_info(utilisateurs)").fetchall()
        }
        if "must_change_password" not in colonnes_utilisateurs:
            db.execute(
                "ALTER TABLE utilisateurs ADD COLUMN must_change_password "
                "INTEGER NOT NULL DEFAULT 1"
            )
        if "derniere_adresse_ip" not in colonnes_utilisateurs:
            db.execute(
                "ALTER TABLE utilisateurs ADD COLUMN derniere_adresse_ip TEXT"
            )

        nombre_utilisateurs = db.execute(
            "SELECT COUNT(*) FROM utilisateurs"
        ).fetchone()[0]
        if nombre_utilisateurs == 0 and creer_admin:
            nom_admin = os.environ.get("NETWATCH_ADMIN_USERNAME", "admin").strip()
            if not re.fullmatch(r"[A-Za-z0-9._-]{3,50}", nom_admin):
                raise ValueError(
                    "NETWATCH_ADMIN_USERNAME doit contenir de 3 à 50 caractères "
                    "alphanumériques, point, tiret ou souligné."
                )
            mot_de_passe_admin = os.environ.get("NETWATCH_ADMIN_PASSWORD")
            if mot_de_passe_admin and not mot_de_passe_valide(mot_de_passe_admin):
                raise ValueError(
                    "NETWATCH_ADMIN_PASSWORD doit contenir au moins 12 caractères, "
                    "une minuscule, une majuscule, un chiffre et un symbole."
                )
            if not mot_de_passe_admin:
                mot_de_passe_admin = generer_mot_de_passe_initial()
                print(
                    "Compte administrateur NetWatch initialisé. "
                    f"Identifiant : {nom_admin} | Mot de passe temporaire : "
                    f"{mot_de_passe_admin}"
                )
            db.execute(
                """
                INSERT INTO utilisateurs (
                    nom_utilisateur,
                    nom_complet,
                    mot_de_passe_hash,
                    role,
                    actif,
                    must_change_password
                ) VALUES (?, ?, ?, 'Admin', 1, 1)
                """,
                (
                    nom_admin,
                    "Administrateur",
                    generate_password_hash(mot_de_passe_admin),
                ),
            )

        parametres_par_defaut = {
            "intervalle_verification": "60",
            "verification_auto": "1",
            "seuil_indisponibilite": "1",
        }
        for cle, valeur in parametres_par_defaut.items():
            db.execute(
                """
                INSERT OR IGNORE INTO parametres_supervision (cle, valeur)
                VALUES (?, ?)
                """,
                (cle, valeur),
            )

        if charger_donnees_demo:
            db.execute(
                """
                DELETE FROM equipements
                WHERE nom IN (
                    'PC-Direction',
                    'PC-Comptabilite',
                    'PC-RH',
                    'PC-Informatique',
                    'Serveur-Web',
                    'Serveur-DNS'
                )
                """
            )

            for nom, type_eq, ip, vlan in EQUIPEMENTS_INITIAUX:
                mode = "DEMO" if ip == "192.168.10.1" or type_eq == "Switch" else "REAL"
                db.execute("""
                    INSERT INTO equipements
                    (nom, type, ip, vlan, statut, mode)
                    VALUES (?, ?, ?, ?, 'Disponible', ?)
                    ON CONFLICT(nom) DO UPDATE SET
                        type = excluded.type,
                        ip = excluded.ip,
                        vlan = excluded.vlan,
                        mode = excluded.mode
                """, (nom, type_eq, ip, vlan, mode))


def enregistrer_verification(equipement, resultat, mode, detail=""):
    date_verification = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with connecter_db() as db:
        db.execute("""
            INSERT INTO historique_supervision (
                equipement_id,
                equipement_nom,
                adresse_ip,
                resultat,
                mode,
                detail,
                date_verification
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            equipement["id"],
            equipement["nom"],
            equipement["ip"],
            resultat,
            mode,
            detail,
            date_verification
        ))
        db.execute("""
            UPDATE equipements
            SET derniere_verification = ?
            WHERE id = ?
        """, (date_verification, equipement["id"]))


def enregistrer_evenement(
    equipement_id,
    equipement_nom,
    type_evenement,
    description,
    db=None
):
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    requete = """
        INSERT INTO evenements (
            equipement_id,
            equipement_nom,
            type_evenement,
            description,
            date_evenement
        )
        VALUES (?, ?, ?, ?, ?)
    """
    valeurs = (
        equipement_id,
        equipement_nom,
        type_evenement,
        description,
        maintenant
    )

    if db is None:
        with connecter_db() as connexion:
            connexion.execute(requete, valeurs)
    else:
        db.execute(requete, valeurs)


def creer_notification(
    equipement_id,
    equipement_nom,
    titre,
    message,
    niveau,
    db=None
):
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    requete = """
        INSERT INTO notifications (
            equipement_id,
            equipement_nom,
            titre,
            message,
            niveau,
            date_creation
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """
    valeurs = (
        equipement_id,
        equipement_nom,
        titre,
        message,
        niveau,
        maintenant
    )

    if db is None:
        with connecter_db() as connexion:
            connexion.execute(requete, valeurs)
    else:
        db.execute(requete, valeurs)


def programmer_alertes_externes(db, titre, message):
    destinataires = destinataires_configures(slug_tenant_actuel())
    if not destinataires:
        return

    maintenant = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db.executemany(
        """
        INSERT INTO alertes_externes (
            canal, destinataire, titre, message, prochaine_tentative, cree_le
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        [
            (canal, destinataire, titre, message, maintenant, maintenant)
            for canal, destinataire in destinataires
        ],
    )


def traiter_resultat_sonde(service, statut, detail):
    if statut not in {"Disponible", "En panne", "Avertissement"}:
        raise ValueError("État de sonde invalide.")

    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    resultat_historique = (
        "Disponible" if statut == "Disponible"
        else "Indisponible" if statut == "En panne"
        else "Avertissement"
    )
    with connecter_db() as db:
        db.execute("BEGIN IMMEDIATE")
        actuel = db.execute(
            "SELECT statut FROM services_surveillance WHERE id = ?",
            (service["id"],),
        ).fetchone()
        if actuel is None:
            return

        ancien_statut = actuel["statut"]
        db.execute(
            """
            UPDATE services_surveillance
            SET statut = ?, derniere_verification = ?
            WHERE id = ?
            """,
            (statut, maintenant, service["id"]),
        )
        db.execute(
            """
            INSERT INTO historique_supervision (
                equipement_nom, adresse_ip, resultat, mode, detail,
                date_verification
            )
            VALUES (?, ?, ?, 'REAL', ?, ?)
            """,
            (
                service["nom"],
                service["cible"],
                resultat_historique,
                detail,
                maintenant,
            ),
        )

        if statut == ancien_statut:
            return

        if statut == "En panne":
            nom_evenement = "Panne"
        elif ancien_statut == "En panne":
            nom_evenement = "Rétablissement"
        elif statut == "Avertissement":
            nom_evenement = "Avertissement"
        else:
            nom_evenement = "État initial"
        enregistrer_evenement(
            None,
            service["nom"],
            nom_evenement,
            detail,
            db=db,
        )
        enregistrer_activite(
            "sonde",
            f"Sonde {service['nom']} : {statut}",
            detail,
            source="moteur",
            db=db,
        )

        if statut == "En panne":
            incident_existant = db.execute(
                """
                SELECT id FROM incidents
                WHERE equipement = ? AND statut = 'Ouvert'
                  AND message LIKE 'Panne détectée automatiquement%'
                """,
                (service["nom"],),
            ).fetchone()
            if incident_existant is None:
                db.execute(
                    """
                    INSERT INTO incidents (
                        equipement, message, niveau, date_creation, statut, priorite
                    ) VALUES (?, ?, 'Critique', ?, 'Ouvert', 'Critique')
                    """,
                    (
                        service["nom"],
                        f"Panne détectée automatiquement : {detail}",
                        maintenant,
                    ),
                )
                creer_notification(
                    None,
                    service["nom"],
                    "Sonde indisponible",
                    detail,
                    "Critique",
                    db=db,
                )
                programmer_alertes_externes(
                    db,
                    "Sonde indisponible",
                    f"{service['nom']} : {detail}",
                )
        else:
            if ancien_statut == "En panne":
                db.execute(
                    """
                    UPDATE incidents
                    SET statut = ?, date_resolution = ?
                    WHERE equipement = ? AND statut = 'Ouvert'
                      AND message LIKE 'Panne détectée automatiquement%'
                    """,
                    (STATUT_RESOLU, maintenant, service["nom"]),
                )
                creer_notification(
                    None,
                    service["nom"],
                    "Sonde rétablie",
                    detail,
                    "Information",
                    db=db,
                )
                programmer_alertes_externes(
                    db,
                    "Sonde rétablie",
                    f"{service['nom']} : {detail}",
                )
            if statut == "Avertissement":
                creer_notification(
                    None,
                    service["nom"],
                    "Avertissement de sonde",
                    detail,
                    "Avertissement",
                    db=db,
                )


def analyser_correlation_panne(db, equipement_id):
    etats = {
        ligne["id"]: ligne
        for ligne in db.execute(
            "SELECT id, nom, statut FROM equipements"
        ).fetchall()
    }
    if equipement_id not in etats:
        return None, 0

    parents = {}
    enfants = {}
    for liaison in db.execute(
        """
        SELECT parent_id, child_id
        FROM equipement_liaisons
        WHERE parent_id IS NOT NULL AND child_id IS NOT NULL
        """
    ).fetchall():
        parents.setdefault(liaison["child_id"], set()).add(liaison["parent_id"])
        enfants.setdefault(liaison["parent_id"], set()).add(liaison["child_id"])

    vus = {equipement_id}
    frontiere = [equipement_id]
    while frontiere:
        enfant = frontiere.pop()
        for parent_id in parents.get(enfant, ()):
            if parent_id in vus or parent_id not in etats:
                continue
            vus.add(parent_id)
            frontiere.append(parent_id)
            if etats[parent_id]["statut"] == STATUT_EN_PANNE:
                racine_id = parent_id
                while True:
                    parents_en_panne = [
                        parent_id for parent_id in parents.get(racine_id, ())
                        if parent_id in etats
                        and etats[parent_id]["statut"] == STATUT_EN_PANNE
                    ]
                    if not parents_en_panne:
                        break
                    racine_id = min(parents_en_panne)
                return etats[racine_id], 0

    descendants = set()
    frontiere = [equipement_id]
    while frontiere:
        parent_id = frontiere.pop()
        for enfant_id in enfants.get(parent_id, ()):
            if enfant_id in descendants or enfant_id == equipement_id:
                continue
            descendants.add(enfant_id)
            frontiere.append(enfant_id)
    return None, len(descendants)


def traiter_changement_etat(equipement_id, nouvel_etat, detail):
    if nouvel_etat not in ("Disponible", STATUT_EN_PANNE):
        raise ValueError("Le nouvel état de l'équipement n'est pas valide.")

    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    message_panne = "Panne détectée automatiquement"

    with connecter_db() as db:
        db.execute("BEGIN IMMEDIATE")
        equipement = db.execute("""
            SELECT id, nom, statut
            FROM equipements
            WHERE id = ?
        """, (equipement_id,)).fetchone()

        if equipement is None or equipement["statut"] == nouvel_etat:
            return

        db.execute("""
            UPDATE equipements
            SET statut = ?, derniere_verification = ?
            WHERE id = ?
        """, (nouvel_etat, maintenant, equipement_id))

        type_evenement = "Panne" if nouvel_etat == STATUT_EN_PANNE else "Rétablissement"
        description = detail or (
            "Panne détectée automatiquement" if nouvel_etat == STATUT_EN_PANNE
            else "Équipement rétabli automatiquement"
        )
        enregistrer_activite(
            "supervision",
            f"État mis à jour : {equipement['nom']} -> {nouvel_etat}",
            f"{type_evenement} · {description}",
            source="moteur",
            db=db,
        )

        if nouvel_etat == STATUT_EN_PANNE:
            incident_existant = db.execute("""
                SELECT id FROM incidents
                WHERE equipement = ?
                  AND statut = 'Ouvert'
                  AND message LIKE ?
            """, (equipement["nom"], f"{message_panne}%")).fetchone()

            if incident_existant is None:
                message = (
                    f"{message_panne} : {detail}"
                    if detail
                    else message_panne
                )
                db.execute("""
                    INSERT INTO incidents
                    (equipement, message, niveau, date_creation, statut, priorite)
                    VALUES (?, ?, 'Critique', ?, 'Ouvert', 'Critique')
                """, (equipement["nom"], message, maintenant))
                enregistrer_evenement(
                    equipement["id"],
                    equipement["nom"],
                    "Panne",
                    "Panne détectée automatiquement",
                    db=db
                )
                racine_en_panne, nombre_en_avals = analyser_correlation_panne(
                    db,
                    equipement["id"],
                )
                if racine_en_panne is not None:
                    enregistrer_activite(
                        "supervision",
                        "Alerte aval corrélée",
                        (
                            f"{equipement['nom']} est en panne en aval de "
                            f"{racine_en_panne['nom']}; aucun SMS individuel envoyé."
                        ),
                        source="moteur",
                        db=db,
                    )
                else:
                    titre_alerte = (
                        "Panne racine détectée"
                        if nombre_en_avals
                        else "Panne détectée"
                    )
                    impact_aval = (
                        f" {nombre_en_avals} équipement(s) configuré(s) en aval "
                        "peuvent être impactés; leurs alertes individuelles seront "
                        "corrélées tant que cette panne persiste."
                        if nombre_en_avals
                        else ""
                    )
                    programmer_alertes_externes(
                        db,
                        titre_alerte,
                        (
                            f"{equipement['nom']} "
                            f"({detail or 'état indisponible'}).{impact_aval}"
                        ),
                    )
                creer_notification(
                    equipement["id"],
                    equipement["nom"],
                    "Panne détectée",
                    "Une panne a été détectée sur cet équipement.",
                    "Critique",
                    db=db
                )
        else:
            incident_automatique_ouvert = db.execute("""
                SELECT id FROM incidents
                WHERE equipement = ?
                  AND statut = 'Ouvert'
                  AND message LIKE ?
            """, (equipement["nom"], f"{message_panne}%")).fetchone()

            if incident_automatique_ouvert is not None:
                db.execute("""
                    UPDATE incidents
                    SET statut = ?, date_resolution = ?
                    WHERE equipement = ?
                      AND statut = 'Ouvert'
                      AND message LIKE ?
                """, (
                    STATUT_RESOLU,
                    maintenant,
                    equipement["nom"],
                    f"{message_panne}%"
                ))
                enregistrer_evenement(
                    equipement["id"],
                    equipement["nom"],
                    "Rétablissement",
                    "Équipement rétabli automatiquement",
                    db=db
                )
                creer_notification(
                    equipement["id"],
                    equipement["nom"],
                    "Équipement rétabli",
                    "L'équipement est de nouveau disponible.",
                    "Information",
                    db=db
                )
                programmer_alertes_externes(
                    db,
                    "Équipement rétabli",
                    f"{equipement['nom']} est de nouveau disponible.",
                )


@app.route("/demo/test-detection/<int:equipement_id>", methods=["POST"])
def test_detection(equipement_id):
    traiter_changement_etat(
        equipement_id,
        STATUT_EN_PANNE,
        "Panne de test en mode démonstration"
    )
    flash("Test de détection exécuté.", "info")
    return redirect(url_for("accueil"))


@app.route("/demo/test-retablissement/<int:equipement_id>", methods=["POST"])
def test_retablissement(equipement_id):
    traiter_changement_etat(
        equipement_id,
        "Disponible",
        "Équipement rétabli en mode démonstration"
    )
    flash("Test de rétablissement exécuté.", "success")
    return redirect(url_for("accueil"))


@app.route("/notifications")
def notifications():
    niveau_filtre = request.args.get("niveau", "").strip()
    etat_filtre = request.args.get("lu", "").strip()
    recherche = request.args.get("recherche", "").strip()

    conditions = []
    parametres = []
    if niveau_filtre:
        conditions.append("niveau = ?")
        parametres.append(niveau_filtre)
    if etat_filtre in ("0", "1"):
        conditions.append("lu = ?")
        parametres.append(int(etat_filtre))
    if recherche:
        conditions.append("(titre LIKE ? OR message LIKE ? OR equipement_nom LIKE ?)")
        terme = f"%{recherche}%"
        parametres.extend([terme, terme, terme])

    sql = "SELECT * FROM notifications"
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY id DESC LIMIT 200"

    with connecter_db() as db:
        liste_notifications = db.execute(sql, parametres).fetchall()
        non_lues = db.execute("""
            SELECT COUNT(*)
            FROM notifications
            WHERE lu = 0
        """).fetchone()[0]

    return render_template(
        "notifications.html",
        notifications=liste_notifications,
        non_lues=non_lues,
        niveau_filtre=niveau_filtre,
        etat_filtre=etat_filtre,
        recherche=recherche,
    )


@app.route("/notifications/lire-tout", methods=["POST"])
def marquer_toutes_notifications_lues():
    with closing(connecter_db()) as db:
        with db:
            db.execute("UPDATE notifications SET lu = 1 WHERE lu = 0")
    flash("Toutes les notifications ont été marquées comme lues.", "success")
    return redirect(url_for("notifications"))


@app.route(
    "/notifications/lire/<int:notification_id>",
    methods=["POST"]
)
def lire_notification(notification_id):
    with connecter_db() as db:
        resultat = db.execute("""
            UPDATE notifications
            SET lu = 1
            WHERE id = ?
        """, (notification_id,))

    if resultat.rowcount:
        flash("Notification marquée comme lue.", "success")
    else:
        flash("Notification introuvable.", "warning")
    return redirect(url_for("notifications"))


@app.route("/historique")
def historique():
    with connecter_db() as db:
        verifications = db.execute("""
            SELECT
                equipement_nom,
                adresse_ip,
                resultat,
                mode,
                detail,
                date_verification
            FROM historique_supervision
            ORDER BY id DESC
            LIMIT 200
        """).fetchall()

        disponibilite_historique = db.execute("""
            SELECT
                substr(date_verification, 1, 10) AS jour,
                ROUND(
                    100.0 * SUM(CASE WHEN resultat = 'Disponible' THEN 1 ELSE 0 END) / COUNT(*),
                    1
                ) AS pourcentage
            FROM historique_supervision
            WHERE date_verification >= datetime('now', '-7 days')
            GROUP BY substr(date_verification, 1, 10)
            ORDER BY jour ASC
        """).fetchall()

    return render_template(
        "historique.html",
        verifications=verifications,
        disponibilite_historique=disponibilite_historique,
    )


@app.route("/rapports")
def rapports():
    periode = request.args.get("periode", default=7, type=int)
    if periode not in (7, 30, 90):
        periode = 7

    maintenant = datetime.now()
    date_debut = maintenant - timedelta(days=periode)
    donnees = charger_donnees_rapport(periode, maintenant)

    return render_template(
        "rapports.html",
        periode=periode,
        date_debut=date_debut.strftime("%d/%m/%Y %H:%M"),
        date_fin=maintenant.strftime("%d/%m/%Y %H:%M"),
        **donnees
    )


@app.route("/previsions")
def previsions():
    maintenant = datetime.now(timezone.utc)
    limite = (maintenant - timedelta(days=7)).isoformat(timespec="seconds")
    limite_superieure = maintenant.isoformat(timespec="seconds")
    with closing(connecter_db()) as db:
        echantillons = db.execute(
            """
            SELECT e.id AS equipement_id, e.nom AS equipement_nom,
                   m.collecte_le, m.cpu_percent, m.memory_percent,
                   m.disk_percent
            FROM mesures_agents m
            JOIN equipements e ON e.id = m.equipement_id
            WHERE m.collecte_le >= ? AND m.collecte_le <= ?
            ORDER BY e.id, m.collecte_le
            """,
            (limite, limite_superieure),
        ).fetchall()

    par_equipement = {}
    for echantillon in echantillons:
        par_equipement.setdefault(
            echantillon["equipement_id"],
            {
                "nom": echantillon["equipement_nom"],
                "echantillons": [],
            },
        )["echantillons"].append(echantillon)

    previsions_calculees = []
    for equipement in par_equipement.values():
        for prevision in prevoir_saturation(
            equipement["echantillons"],
            maintenant,
        ):
            previsions_calculees.append({
                **prevision,
                "equipement": equipement["nom"],
            })
    previsions_calculees.sort(
        key=lambda prevision: prevision["heures_estimees"]
    )
    return render_template(
        "previsions.html",
        previsions=previsions_calculees,
        date_calcul=maintenant.strftime("%Y-%m-%d %H:%M UTC"),
    )


def charger_donnees_rapport(periode, maintenant):
    date_debut = maintenant - timedelta(days=periode)

    with closing(connecter_db()) as db:
        evenements = db.execute(f"""
            SELECT equipement_nom, type_evenement, description, date_evenement
            FROM evenements
            ORDER BY id
        """).fetchall()
        verifications = db.execute("""
            SELECT resultat, mode, date_verification
            FROM historique_supervision
            ORDER BY id
        """).fetchall()

        incidents_ouverts = db.execute("""
            SELECT COUNT(*) FROM incidents
            WHERE statut = 'Ouvert'
        """).fetchone()[0]

        total_equipements = db.execute(
            "SELECT COUNT(*) FROM equipements"
        ).fetchone()[0]

    indicateurs = calculer_indicateurs(
        evenements,
        verifications,
        date_debut,
        maintenant,
    )
    return {
        **indicateurs,
        "incidents_ouverts": incidents_ouverts,
        "total_equipements": total_equipements,
    }


@app.route("/rapports/csv")
def exporter_rapport_csv():
    periode = request.args.get("periode", default=7, type=int)
    if periode not in (7, 30, 90):
        periode = 7

    maintenant = datetime.now()
    donnees = charger_donnees_rapport(periode, maintenant)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["equipement_nom", "type_evenement", "description", "date_evenement"])
    for evenement in donnees["evenements"]:
        writer.writerow([
            evenement["equipement_nom"],
            evenement["type_evenement"],
            evenement["description"],
            evenement["date_evenement"],
        ])

    export = output.getvalue().encode("utf-8")
    return send_file(
        io.BytesIO(export),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"netwatch_rapport_{periode}_jours.csv",
    )


@app.route("/rapports/excel")
def exporter_rapport_excel():
    periode = request.args.get("periode", default=7, type=int)
    if periode not in (7, 30, 90):
        periode = 7

    maintenant = datetime.now()
    date_debut = maintenant - timedelta(days=periode)
    donnees = charger_donnees_rapport(periode, maintenant)
    export = creer_rapport_excel(
        donnees,
        periode,
        date_debut,
        maintenant,
    )
    return send_file(
        export,
        mimetype=(
            "application/vnd.openxmlformats-officedocument."
            "spreadsheetml.sheet"
        ),
        as_attachment=True,
        download_name=f"netwatch_rapport_{periode}_jours.xlsx",
    )


@app.route("/rapports/pdf")
def exporter_rapport_pdf():
    periode = request.args.get("periode", default=7, type=int)
    if periode not in (7, 30, 90):
        periode = 7

    maintenant = datetime.now()
    date_debut = maintenant - timedelta(days=periode)
    donnees = charger_donnees_rapport(periode, maintenant)

    buffer = BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=29,
        textColor=colors.HexColor("#173b70"),
        alignment=TA_CENTER,
        spaceAfter=6 * mm,
    ))
    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        leading=16,
        textColor=colors.HexColor("#52647a"),
        alignment=TA_CENTER,
        spaceAfter=3 * mm,
    ))
    styles.add(ParagraphStyle(
        name="ReportSection",
        parent=styles["Heading2"],
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#173b70"),
        spaceBefore=5 * mm,
        spaceAfter=3 * mm,
    ))
    styles.add(ParagraphStyle(
        name="ReportCell",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10,
        spaceAfter=0,
    ))
    styles.add(ParagraphStyle(
        name="ReportNotice",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#718096"),
        alignment=TA_CENTER,
    ))

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=16 * mm,
        leftMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"NetWatch - Rapport de supervision ({periode} jours)",
        author="NetWatch",
    )
    story = [
        Paragraph("NETWATCH", styles["ReportTitle"]),
        Paragraph("Rapport de supervision réseau", styles["ReportSubtitle"]),
        Paragraph(
            f"Période analysée : du {date_debut.strftime('%d/%m/%Y %H:%M')} "
            f"au {maintenant.strftime('%d/%m/%Y %H:%M')}",
            styles["ReportSubtitle"],
        ),
        Paragraph(
            f"Généré le {maintenant.strftime('%d/%m/%Y à %H:%M')}",
            styles["ReportSubtitle"],
        ),
        Paragraph(
            "Source : événements enregistrés dans SQLite. "
            "Les données du mode démonstration ne prouvent pas une "
            "connectivité réelle.",
            styles["ReportNotice"],
        ),
        Spacer(1, 7 * mm),
        Paragraph("Statistiques générales", styles["ReportSection"]),
    ]

    resume = [
        ["Indicateur", "Résultat"],
        ["Pannes sur la période", str(donnees["total_pannes"])],
        ["Rétablissements sur la période", str(donnees["total_retablissements"])],
        [
            "Disponibilité observée (contrôles réels)",
            (
                f'{donnees["disponibilite"]:.2f}%'
                if donnees["disponibilite"] is not None
                else "N/D — aucun contrôle réel"
            ),
        ],
        [
            "Temps moyen de rétablissement",
            (
                f'{donnees["temps_retablissement_moyen"]:.1f} min'
                if donnees["temps_retablissement_moyen"] is not None
                else "N/D — aucun rétablissement mesuré"
            ),
        ],
        ["Indisponibilité cumulée observée", f'{donnees["indisponibilite_minutes"]:.1f} min'],
        ["Incidents actuellement ouverts", str(donnees["incidents_ouverts"])],
        ["Équipements enregistrés", str(donnees["total_equipements"])],
    ]
    resume_table = Table(resume, colWidths=[120 * mm, 55 * mm], repeatRows=1)
    resume_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#173b70")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f4f7fb")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#f4f7fb"),
        ]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d8e0ea")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([
        resume_table,
        Paragraph("Historique des événements", styles["ReportSection"]),
    ])

    evenements = [[
        Paragraph("<b>Équipement</b>", styles["ReportCell"]),
        Paragraph("<b>Événement</b>", styles["ReportCell"]),
        Paragraph("<b>Description</b>", styles["ReportCell"]),
        Paragraph("<b>Date</b>", styles["ReportCell"]),
    ]]
    for evenement in donnees["evenements"]:
        evenements.append([
            Paragraph(
                escape(str(evenement["equipement_nom"] or "—")),
                styles["ReportCell"],
            ),
            Paragraph(
                escape(str(evenement["type_evenement"] or "—")),
                styles["ReportCell"],
            ),
            Paragraph(
                escape(str(evenement["description"] or "—")),
                styles["ReportCell"],
            ),
            Paragraph(
                escape(str(evenement["date_evenement"] or "—")),
                styles["ReportCell"],
            ),
        ])
    if not donnees["evenements"]:
        evenements.append([
            Paragraph("Aucun événement pour cette période.", styles["ReportCell"]),
            "",
            "",
            "",
        ])

    events_table = Table(
        evenements,
        colWidths=[35 * mm, 32 * mm, 75 * mm, 33 * mm],
        repeatRows=1,
        hAlign="LEFT",
    )
    events_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#173b70")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#f4f7fb"),
        ]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d8e0ea")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(events_table)

    def ajouter_pied_de_page(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#d8e0ea"))
        canvas.line(16 * mm, 13 * mm, A4[0] - 16 * mm, 13 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#718096"))
        canvas.drawString(16 * mm, 8 * mm, "NetWatch - Rapport de supervision")
        canvas.drawRightString(
            A4[0] - 16 * mm,
            8 * mm,
            f"Page {doc.page}",
        )
        canvas.restoreState()

    document.build(
        story,
        onFirstPage=ajouter_pied_de_page,
        onLaterPages=ajouter_pied_de_page,
    )
    buffer.seek(0)
    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=(
            f"netwatch_rapport_{periode}_jours_"
            f"{maintenant.strftime('%Y%m%d_%H%M')}.pdf"
        ),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("platform_user_id"):
        return redirect(url_for("gestion_entreprises"))

    if utilisateur_connecte() is not None:
        return redirect(url_for("accueil"))

    if request.method == "POST":
        slug_entreprise = request.form.get(
            "slug_entreprise",
            TENANT_DEFAULT_SLUG,
        ).strip().lower()[:50]
        nom_utilisateur = request.form.get("nom_utilisateur", "").strip()[:50]
        mot_de_passe = request.form.get("mot_de_passe", "")
        adresse_ip = request.remote_addr or "unknown"
        maintenant = datetime.now()

        tenant = rechercher_tenant(slug=slug_entreprise)
        utilisateur = None
        authentifie = False
        bloque = False
        if tenant is not None and tenant["actif"]:
            g.tenant = tenant
            g.tenant_db_path = chemin_db_tenant(tenant)
            with closing(connecter_db()) as db:
                bloque = _valider_tentative_auth(
                    db,
                    "entreprise",
                    nom_utilisateur.casefold(),
                    adresse_ip,
                    maintenant,
                )
                if not bloque:
                    utilisateur = db.execute(
                        """
                        SELECT * FROM utilisateurs
                        WHERE nom_utilisateur = ? AND actif = 1
                        """,
                        (nom_utilisateur,),
                    ).fetchone()

                if (
                    not bloque
                    and utilisateur
                    and check_password_hash(
                        utilisateur["mot_de_passe_hash"],
                        mot_de_passe,
                    )
                ):
                    ancienne_adresse = utilisateur["derniere_adresse_ip"]
                    changement_adresse = bool(
                        ancienne_adresse and ancienne_adresse != adresse_ip
                    )
                    with db:
                        db.execute(
                            """
                            DELETE FROM tentatives_auth
                            WHERE nom_utilisateur = ? AND adresse_ip = ?
                            """,
                            (nom_utilisateur.casefold(), adresse_ip),
                        )
                        db.execute(
                            """
                            UPDATE utilisateurs
                            SET derniere_connexion = ?, derniere_adresse_ip = ?
                            WHERE id = ?
                            """,
                            (
                                maintenant.strftime("%Y-%m-%d %H:%M:%S"),
                                adresse_ip,
                                utilisateur["id"],
                            ),
                        )
                        if changement_adresse:
                            _enregistrer_evenement_securite(
                                db,
                                "entreprise",
                                nom_utilisateur,
                                adresse_ip,
                                "Nouvelle adresse de connexion",
                                "Élevée",
                                (
                                    f"Adresse précédente : {ancienne_adresse}; "
                                    f"nouvelle adresse : {adresse_ip}."
                                ),
                                maintenant=maintenant,
                            )
                            programmer_alertes_externes(
                                db,
                                "Nouvelle adresse de connexion",
                                (
                                    f"L’utilisateur {nom_utilisateur} s’est connecté "
                                    f"depuis une nouvelle adresse : {adresse_ip}."
                                ),
                            )
                    authentifie = True
                else:
                    if not bloque:
                        _enregistrer_echec_auth(
                            db,
                            "entreprise",
                            nom_utilisateur.casefold(),
                            adresse_ip,
                            maintenant,
                        )

        else:
            cle_tentative = f"{slug_entreprise}:{nom_utilisateur}".casefold()[:100]
            with closing(connecter_catalogue()) as catalogue:
                bloque = _valider_tentative_auth(
                    catalogue,
                    "plateforme",
                    cle_tentative,
                    adresse_ip,
                    maintenant,
                )
                if not bloque:
                    _enregistrer_echec_auth(
                        catalogue,
                        "plateforme",
                        cle_tentative,
                        adresse_ip,
                        maintenant,
                        tenant_slug=slug_entreprise,
                    )

        if authentifie and utilisateur:
            session.clear()
            session["tenant_id"] = tenant["id"]
            session["tenant_slug"] = tenant["slug"]
            session["user_id"] = utilisateur["id"]
            session["role"] = utilisateur["role"]
            session["nom_utilisateur"] = utilisateur["nom_utilisateur"]
            session["nom_complet"] = utilisateur["nom_complet"]
            enregistrer_activite(
                "authentification",
                "Connexion réussie",
                f"{utilisateur['nom_utilisateur']} ({utilisateur['role']})",
                source="interface",
            )
            if utilisateur["must_change_password"]:
                flash("Choisissez un nouveau mot de passe pour terminer la connexion.", "warning")
                return redirect(url_for("changer_mot_de_passe"))
            flash("Connexion réussie. Bienvenue dans NetWatch.", "success")
            return redirect(url_for("accueil"))

        flash("Entreprise, identifiant ou mot de passe incorrect.", "danger")

    return render_template(
        "login.html",
        slug_entreprise=request.form.get("slug_entreprise", TENANT_DEFAULT_SLUG),
    )


@app.route("/plateforme/connexion", methods=["GET", "POST"])
def connexion_plateforme():
    if session.get("platform_user_id"):
        return redirect(url_for("gestion_entreprises"))

    if request.method == "POST":
        nom_utilisateur = request.form.get("nom_utilisateur", "").strip()[:50]
        mot_de_passe = request.form.get("mot_de_passe", "")
        adresse_ip = request.remote_addr or "unknown"
        maintenant = datetime.now()
        with closing(connecter_catalogue()) as catalogue:
            bloque = _valider_tentative_auth(
                catalogue,
                "plateforme",
                nom_utilisateur.casefold(),
                adresse_ip,
                maintenant,
            )
            administrateur = None
            if not bloque:
                administrateur = catalogue.execute(
                    """
                    SELECT * FROM administrateurs_plateforme
                    WHERE nom_utilisateur = ? AND actif = 1
                    """,
                    (nom_utilisateur,),
                ).fetchone()

        if not bloque and administrateur and check_password_hash(
            administrateur["mot_de_passe_hash"],
            mot_de_passe,
        ):
            session.clear()
            session["platform_user_id"] = administrateur["id"]
            session["nom_utilisateur"] = administrateur["nom_utilisateur"]
            with closing(connecter_catalogue()) as catalogue:
                with catalogue:
                    catalogue.execute(
                        """
                        DELETE FROM tentatives_auth_plateforme
                        WHERE nom_utilisateur = ? AND adresse_ip = ?
                        """,
                        (nom_utilisateur.casefold(), adresse_ip),
                    )
                    catalogue.execute(
                        """
                        UPDATE administrateurs_plateforme
                        SET derniere_connexion = ?
                        WHERE id = ?
                        """,
                        (
                            maintenant.strftime("%Y-%m-%d %H:%M:%S"),
                            administrateur["id"],
                        ),
                    )
            if administrateur["must_change_password"]:
                return redirect(url_for("changer_mot_de_passe_plateforme"))
            return redirect(url_for("gestion_entreprises"))

        if not bloque:
            with closing(connecter_catalogue()) as catalogue:
                _enregistrer_echec_auth(
                    catalogue,
                    "plateforme",
                    nom_utilisateur.casefold(),
                    adresse_ip,
                    maintenant,
                )
        flash("Identifiant ou mot de passe incorrect.", "danger")

    return render_template("connexion_plateforme.html")


@app.route("/plateforme/mot-de-passe", methods=["GET", "POST"])
def changer_mot_de_passe_plateforme():
    administrateur = getattr(g, "platform_user", None)
    if administrateur is None:
        return redirect(url_for("connexion_plateforme"))

    if request.method == "POST":
        actuel = request.form.get("mot_de_passe_actuel", "")
        nouveau = request.form.get("nouveau_mot_de_passe", "")
        confirmation = request.form.get("confirmation", "")
        with closing(connecter_catalogue()) as catalogue:
            compte = catalogue.execute(
                """
                SELECT mot_de_passe_hash
                FROM administrateurs_plateforme WHERE id = ?
                """,
                (administrateur["id"],),
            ).fetchone()

        if not check_password_hash(compte["mot_de_passe_hash"], actuel):
            flash("Le mot de passe actuel est incorrect.", "danger")
        elif nouveau != confirmation:
            flash("La confirmation ne correspond pas au nouveau mot de passe.", "warning")
        elif not mot_de_passe_valide(nouveau):
            flash(
                "Le nouveau mot de passe doit contenir au moins 12 caractères, "
                "une minuscule, une majuscule, un chiffre et un symbole.",
                "warning",
            )
        elif check_password_hash(compte["mot_de_passe_hash"], nouveau):
            flash("Choisissez un mot de passe différent de l'ancien.", "warning")
        else:
            with closing(connecter_catalogue()) as catalogue:
                with catalogue:
                    catalogue.execute(
                        """
                        UPDATE administrateurs_plateforme
                        SET mot_de_passe_hash = ?, must_change_password = 0
                        WHERE id = ?
                        """,
                        (generate_password_hash(nouveau), administrateur["id"]),
                    )
            session["csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("gestion_entreprises"))

    return render_template(
        "changer_mot_de_passe_plateforme.html",
        changement_obligatoire=bool(administrateur["must_change_password"]),
    )


@app.route("/plateforme/entreprises", methods=["GET", "POST"])
def gestion_entreprises():
    if request.method == "POST":
        nom = request.form.get("nom", "").strip()
        slug = request.form.get("slug", "").strip().lower()
        nom_admin = request.form.get("nom_utilisateur", "").strip()
        nom_complet = request.form.get("nom_complet", "").strip()
        mot_de_passe = request.form.get("mot_de_passe", "")

        if not nom or len(nom) > 100:
            flash("Le nom de l’entreprise est obligatoire (100 caractères maximum).", "warning")
        elif not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,48}[a-z0-9])", slug):
            flash(
                "Le code entreprise doit contenir de 3 à 50 caractères "
                "minuscules, chiffres ou tirets.",
                "warning",
            )
        elif slug == TENANT_DEFAULT_SLUG:
            flash("Ce code est réservé à l’espace existant.", "warning")
        elif not re.fullmatch(r"[A-Za-z0-9._-]{3,50}", nom_admin):
            flash("L’identifiant administrateur est invalide.", "warning")
        elif not nom_complet or len(nom_complet) > 100:
            flash("Le nom de l’administrateur est obligatoire.", "warning")
        elif not mot_de_passe_valide(mot_de_passe):
            flash(
                "Le mot de passe doit contenir au moins 12 caractères, "
                "une minuscule, une majuscule, un chiffre et un symbole.",
                "warning",
            )
        elif rechercher_tenant(slug=slug) is not None:
            flash("Ce code entreprise est déjà utilisé.", "warning")
        else:
            identifiant_db = f"{uuid.uuid4().hex}.db"
            chemin_db = TENANT_DATA_DIR / identifiant_db
            try:
                initialiser_base_entreprise(
                    chemin_db,
                    nom_admin,
                    nom_complet,
                    mot_de_passe,
                )
                with closing(connecter_catalogue()) as catalogue:
                    with catalogue:
                        catalogue.execute(
                            """
                            INSERT INTO entreprises (
                                slug, nom, fichier_db, actif, date_creation
                            ) VALUES (?, ?, ?, 1, ?)
                            """,
                            (
                                slug,
                                nom,
                                identifiant_db,
                                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            ),
                        )
            except sqlite3.IntegrityError:
                flash("Ce code entreprise ou identifiant administrateur existe déjà.", "warning")
            except (OSError, sqlite3.Error, ValueError):
                LOGGER.exception("Échec de création de l’entreprise %s", slug)
                flash("La création de l’entreprise a échoué.", "danger")
            else:
                flash("Entreprise créée avec sa base de données isolée.", "success")
                return redirect(url_for("gestion_entreprises"))
            finally:
                tenant = rechercher_tenant(slug=slug)
                if tenant is None:
                    for suffixe in ("", "-wal", "-shm"):
                        fichier_temporaire = Path(f"{chemin_db}{suffixe}")
                        if fichier_temporaire.exists():
                            fichier_temporaire.unlink()

    entreprises = []
    with closing(connecter_catalogue()) as catalogue:
        entreprises = catalogue.execute(
            "SELECT * FROM entreprises ORDER BY id"
        ).fetchall()
    return render_template("entreprises_plateforme.html", entreprises=entreprises)


@app.route("/plateforme/entreprises/<int:tenant_id>/statut", methods=["POST"])
def modifier_statut_entreprise(tenant_id):
    try:
        actif = int(request.form.get("actif", ""))
    except ValueError:
        actif = -1
    if actif not in (0, 1):
        flash("Statut d’entreprise invalide.", "warning")
        return redirect(url_for("gestion_entreprises"))

    with closing(connecter_catalogue()) as catalogue:
        with catalogue:
            resultat = catalogue.execute(
                "UPDATE entreprises SET actif = ? WHERE id = ?",
                (actif, tenant_id),
            )
    if resultat.rowcount != 1:
        flash("Entreprise introuvable.", "warning")
    else:
        flash(
            "Entreprise réactivée." if actif else "Entreprise suspendue.",
            "success",
        )
    return redirect(url_for("gestion_entreprises"))


@app.route("/plateforme/securite")
def securite_plateforme():
    with closing(connecter_catalogue()) as catalogue:
        evenements = catalogue.execute(
            """
            SELECT * FROM evenements_securite_plateforme
            ORDER BY id DESC LIMIT 200
            """
        ).fetchall()
    return render_template(
        "securite_plateforme.html",
        evenements=evenements,
    )


@app.route("/securite")
def centre_securite():
    with closing(connecter_db()) as db:
        evenements = db.execute(
            """
            SELECT * FROM evenements_securite
            ORDER BY acquitte ASC, id DESC LIMIT 200
            """
        ).fetchall()
        non_acquittes = db.execute(
            "SELECT COUNT(*) FROM evenements_securite WHERE acquitte = 0"
        ).fetchone()[0]
    return render_template(
        "securite.html",
        evenements=evenements,
        non_acquittes=non_acquittes,
    )


@app.route(
        "/securite/evenements/<int:evenement_id>/acquitter",
        methods=["POST"],
)
def acquitter_evenement_securite(evenement_id):
    with closing(connecter_db()) as db:
        with db:
            resultat = db.execute(
                """
                UPDATE evenements_securite
                SET acquitte = 1, acquitte_par = ?, acquitte_le = ?
                WHERE id = ? AND acquitte = 0
                """,
                (
                    session.get("nom_complet", session.get("nom_utilisateur", "")),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    evenement_id,
                ),
            )
    if resultat.rowcount:
        enregistrer_activite(
            "sécurité",
            "Événement de sécurité acquitté",
            f"Événement #{evenement_id}",
            source="interface",
        )
        flash("Événement de sécurité acquitté.", "success")
    else:
        flash("Événement introuvable ou déjà acquitté.", "info")
    return redirect(url_for("centre_securite"))


@app.route("/logout", methods=["POST"])
def logout():
    administrateur_plateforme = bool(session.get("platform_user_id"))
    session.clear()
    flash("Vous avez été déconnecté.", "info")
    return redirect(
        url_for("connexion_plateforme")
        if administrateur_plateforme
        else url_for("login")
    )


@app.route("/compte/mot-de-passe", methods=["GET", "POST"])
def changer_mot_de_passe():
    utilisateur = utilisateur_connecte()
    if utilisateur is None:
        return redirect(url_for("login"))

    if request.method == "POST":
        mot_de_passe_actuel = request.form.get("mot_de_passe_actuel", "")
        nouveau_mot_de_passe = request.form.get("nouveau_mot_de_passe", "")
        confirmation = request.form.get("confirmation", "")

        if not check_password_hash(
            utilisateur["mot_de_passe_hash"],
            mot_de_passe_actuel,
        ):
            flash("Le mot de passe actuel est incorrect.", "danger")
        elif nouveau_mot_de_passe != confirmation:
            flash("La confirmation ne correspond pas au nouveau mot de passe.", "warning")
        elif not mot_de_passe_valide(nouveau_mot_de_passe):
            flash(
                "Le nouveau mot de passe doit contenir au moins 12 caractères, "
                "une minuscule, une majuscule, un chiffre et un symbole.",
                "warning",
            )
        elif check_password_hash(
            utilisateur["mot_de_passe_hash"],
            nouveau_mot_de_passe,
        ):
            flash("Choisissez un mot de passe différent de l'ancien.", "warning")
        else:
            with closing(connecter_db()) as db:
                with db:
                    db.execute(
                        """
                        UPDATE utilisateurs
                        SET mot_de_passe_hash = ?, must_change_password = 0
                        WHERE id = ?
                        """,
                        (generate_password_hash(nouveau_mot_de_passe), utilisateur["id"]),
                    )
            session["csrf_token"] = secrets.token_urlsafe(32)
            enregistrer_activite(
                "sécurité",
                "Mot de passe modifié",
                utilisateur["nom_utilisateur"],
                source="interface",
            )
            flash("Mot de passe modifié avec succès.", "success")
            return redirect(url_for("accueil"))

    return render_template(
        "changer_mot_de_passe.html",
        changement_obligatoire=bool(utilisateur["must_change_password"]),
    )


@app.route("/utilisateurs", methods=["GET", "POST"])
def gestion_utilisateurs():
    if request.method == "POST":
        nom_utilisateur = request.form.get("nom_utilisateur", "").strip()
        nom_complet = request.form.get("nom_complet", "").strip()
        mot_de_passe = request.form.get("mot_de_passe", "")
        role = request.form.get("role", "Consultation").strip()

        if not re.fullmatch(r"[A-Za-z0-9._-]{3,50}", nom_utilisateur):
            flash(
                "L'identifiant doit contenir de 3 à 50 caractères : lettres, "
                "chiffres, point, tiret ou souligné.",
                "warning",
            )
        elif not nom_complet or len(nom_complet) > 100:
            flash("Le nom complet est obligatoire et limité à 100 caractères.", "warning")
        elif not mot_de_passe_valide(mot_de_passe):
            flash(
                "Le mot de passe doit contenir au moins 12 caractères, "
                "une minuscule, une majuscule, un chiffre et un symbole.",
                "warning",
            )
        elif role not in {"Admin", "Technicien", "Consultation", "Direction"}:
            flash("Rôle invalide.", "warning")
        else:
            with closing(connecter_db()) as db:
                with db:
                    existant = db.execute(
                        "SELECT 1 FROM utilisateurs WHERE nom_utilisateur = ?",
                        (nom_utilisateur,),
                    ).fetchone()
                    if existant is None:
                        db.execute(
                            """
                            INSERT INTO utilisateurs (
                                nom_utilisateur,
                                nom_complet,
                                mot_de_passe_hash,
                                role,
                                actif,
                                must_change_password
                            ) VALUES (?, ?, ?, ?, 1, 1)
                            """,
                            (
                                nom_utilisateur,
                                nom_complet,
                                generate_password_hash(mot_de_passe),
                                role,
                            ),
                        )
            if existant is not None:
                flash("Ce nom d'utilisateur existe déjà.", "warning")
            else:
                flash("Compte utilisateur créé avec succès.", "success")
                enregistrer_activite(
                    "utilisateur",
                    "Création d'un compte utilisateur",
                    f"{nom_utilisateur} ({role})",
                    source="interface",
                )
                return redirect(url_for("gestion_utilisateurs"))

    with closing(connecter_db()) as db:
        utilisateurs = db.execute(
            "SELECT * FROM utilisateurs ORDER BY id"
        ).fetchall()

    return render_template("utilisateurs.html", utilisateurs=utilisateurs)


@app.route("/utilisateurs/<int:utilisateur_id>/role", methods=["POST"])
def modifier_role_utilisateur(utilisateur_id):
    role = request.form.get("role", "").strip()
    if role not in {"Admin", "Technicien", "Consultation", "Direction"}:
        flash("Rôle invalide.", "warning")
        return redirect(url_for("gestion_utilisateurs"))

    if utilisateur_id == session.get("user_id") and role != "Admin":
        flash("Vous ne pouvez pas retirer votre propre rôle Administrateur.", "warning")
        return redirect(url_for("gestion_utilisateurs"))

    with closing(connecter_db()) as db:
        db.execute("BEGIN IMMEDIATE")
        cible = db.execute(
            "SELECT id, nom_utilisateur, role, actif FROM utilisateurs WHERE id = ?",
            (utilisateur_id,),
        ).fetchone()
        if cible is None:
            flash("Utilisateur introuvable.", "warning")
            return redirect(url_for("gestion_utilisateurs"))

        if cible["role"] == "Admin" and cible["actif"] and role != "Admin":
            autres_admins = db.execute(
                """
                SELECT COUNT(*) FROM utilisateurs
                WHERE role = 'Admin' AND actif = 1 AND id != ?
                """,
                (utilisateur_id,),
            ).fetchone()[0]
            if not autres_admins:
                flash("Impossible de retirer le dernier administrateur actif.", "warning")
                return redirect(url_for("gestion_utilisateurs"))

        db.execute(
            "UPDATE utilisateurs SET role = ? WHERE id = ?",
            (role, utilisateur_id),
        )
        db.commit()

    enregistrer_activite(
        "utilisateur",
        "Rôle utilisateur modifié",
        f"{cible['nom_utilisateur']} -> {role}",
        source="interface",
    )
    flash("Rôle utilisateur mis à jour.", "success")
    return redirect(url_for("gestion_utilisateurs"))


@app.route("/utilisateurs/<int:utilisateur_id>/statut", methods=["POST"])
def modifier_statut_utilisateur(utilisateur_id):
    cible_id = session.get("user_id")
    try:
        actif = int(request.form.get("actif", ""))
    except ValueError:
        actif = -1

    if actif not in (0, 1):
        flash("Statut de compte invalide.", "warning")
        return redirect(url_for("gestion_utilisateurs"))
    if utilisateur_id == cible_id and actif == 0:
        flash("Vous ne pouvez pas désactiver votre propre compte.", "warning")
        return redirect(url_for("gestion_utilisateurs"))

    with closing(connecter_db()) as db:
        db.execute("BEGIN IMMEDIATE")
        cible = db.execute(
            "SELECT id, nom_utilisateur, role, actif FROM utilisateurs WHERE id = ?",
            (utilisateur_id,),
        ).fetchone()
        if cible is None:
            flash("Utilisateur introuvable.", "warning")
            return redirect(url_for("gestion_utilisateurs"))

        if cible["role"] == "Admin" and cible["actif"] and not actif:
            autres_admins = db.execute(
                """
                SELECT COUNT(*) FROM utilisateurs
                WHERE role = 'Admin' AND actif = 1 AND id != ?
                """,
                (utilisateur_id,),
            ).fetchone()[0]
            if not autres_admins:
                flash("Impossible de désactiver le dernier administrateur actif.", "warning")
                return redirect(url_for("gestion_utilisateurs"))

        db.execute(
            "UPDATE utilisateurs SET actif = ? WHERE id = ?",
            (actif, utilisateur_id),
        )
        db.commit()

    enregistrer_activite(
        "utilisateur",
        "Compte utilisateur activé" if actif else "Compte utilisateur désactivé",
        cible["nom_utilisateur"],
        source="interface",
    )
    flash("Statut du compte mis à jour.", "success")
    return redirect(url_for("gestion_utilisateurs"))


@app.route("/interventions")
def liste_interventions():
    recherche = request.args.get("recherche", "").strip()
    statut = request.args.get("statut", "").strip()
    priorite = request.args.get("priorite", "").strip()

    conditions = []
    parametres = []
    if recherche:
        terme = f"%{recherche}%"
        conditions.append("(equipement LIKE ? OR message LIKE ?)")
        parametres.extend((terme, terme))
    if statut in ("Ouvert", STATUT_RESOLU):
        conditions.append("statut = ?")
        parametres.append(statut)
    if priorite in PRIORITES_INCIDENT:
        conditions.append("priorite = ?")
        parametres.append(priorite)
    else:
        priorite = ""

    sql = "SELECT * FROM incidents"
    if conditions:
        sql += SQL_WHERE + SQL_AND.join(conditions)
    sql += """
        ORDER BY CASE statut WHEN 'Ouvert' THEN 0 ELSE 1 END,
                 date_creation DESC, id DESC
    """
    with closing(connecter_db()) as db:
        incidents = db.execute(sql, parametres).fetchall()

    return render_template(
        "interventions.html",
        incidents=incidents,
        recherche=recherche,
        statut_filtre=statut,
        priorite_filtre=priorite,
        priorites=PRIORITES_INCIDENT,
    )


@app.route("/interventions/<int:incident_id>")
def detail_intervention(incident_id):
    with closing(connecter_db()) as db:
        incident = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,)
        ).fetchone()
        if incident is None:
            interventions = []
        else:
            interventions = db.execute("""
                SELECT *
                FROM interventions
                WHERE incident_id = ?
                ORDER BY id DESC
            """, (incident_id,)).fetchall()
            commentaires = db.execute(
                """
                SELECT * FROM incident_commentaires
                WHERE incident_id = ?
                ORDER BY id DESC
                """,
                (incident_id,),
            ).fetchall()
            pieces_jointes = db.execute(
                """
                SELECT * FROM incident_pieces_jointes
                WHERE incident_id = ?
                ORDER BY id DESC
                """,
                (incident_id,),
            ).fetchall()

    if incident is None:
        flash("Incident introuvable.", "warning")
        return redirect(url_for("liste_interventions"))

    return render_template(
        "detail_intervention.html",
        incident=incident,
        interventions=interventions,
        commentaires=commentaires,
        pieces_jointes=pieces_jointes,
        priorites=PRIORITES_INCIDENT,
    )


@app.route("/incidents/<int:incident_id>/commentaires", methods=["POST"])
def ajouter_commentaire_incident(incident_id):
    contenu = request.form.get("contenu", "").strip()
    if not contenu or len(contenu) > 5000:
        flash("Le commentaire doit contenir de 1 à 5 000 caractères.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    with closing(connecter_db()) as db:
        incident = db.execute(
            "SELECT equipement FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()
        if incident is None:
            flash("Incident introuvable.", "warning")
            return redirect(url_for("gestion_incidents"))
        with db:
            db.execute(
                """
                INSERT INTO incident_commentaires (
                    incident_id, auteur, contenu, date_creation
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    incident_id,
                    session.get("nom_complet", session.get("nom_utilisateur", "")),
                    contenu,
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )

    enregistrer_activite(
        "incident",
        "Commentaire ajouté à un incident",
        f"Incident #{incident_id} · {incident['equipement']}",
        source="interface",
    )
    flash("Commentaire ajouté à l’incident.", "success")
    return redirect(url_for("detail_intervention", incident_id=incident_id))


@app.route("/incidents/<int:incident_id>/pieces-jointes", methods=["POST"])
def ajouter_piece_jointe_incident(incident_id):
    fichier = request.files.get("fichier")
    if fichier is None or not fichier.filename:
        flash("Sélectionnez un fichier à joindre.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    nom_fichier = secure_filename(fichier.filename)
    extension = Path(nom_fichier).suffix.lower().lstrip(".")
    if not nom_fichier or extension not in EXTENSIONS_PIECES_JOINTES:
        flash(
            "Format refusé. Formats permis : PDF, JPG, PNG, TXT, LOG et CSV.",
            "warning",
        )
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    with closing(connecter_db()) as db:
        incident = db.execute(
            "SELECT equipement FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()
    if incident is None:
        flash("Incident introuvable.", "warning")
        return redirect(url_for("gestion_incidents"))

    dossier = dossier_pieces_jointes_actuel()
    dossier.mkdir(parents=True, exist_ok=True)
    nom_stocke = f"{uuid.uuid4().hex}.{extension}"
    chemin_stocke = dossier / nom_stocke
    try:
        fichier.save(chemin_stocke)
        taille = chemin_stocke.stat().st_size
        if taille == 0:
            chemin_stocke.unlink()
            flash("Le fichier est vide.", "warning")
            return redirect(url_for("detail_intervention", incident_id=incident_id))
        with closing(connecter_db()) as db:
            with db:
                db.execute(
                    """
                    INSERT INTO incident_pieces_jointes (
                        incident_id, nom_fichier, fichier_stocke, taille_octets,
                        ajoute_par, date_ajout
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        nom_fichier,
                        nom_stocke,
                        taille,
                        session.get("nom_complet", session.get("nom_utilisateur", "")),
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                )
    except (OSError, sqlite3.Error):
        if chemin_stocke.exists():
            chemin_stocke.unlink()
        LOGGER.exception("Échec du stockage d’une pièce jointe d’incident")
        flash("L’enregistrement de la pièce jointe a échoué.", "danger")
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    enregistrer_activite(
        "incident",
        "Pièce jointe ajoutée à un incident",
        f"Incident #{incident_id} · {incident['equipement']} · {nom_fichier}",
        source="interface",
    )
    flash("Pièce jointe ajoutée à l’incident.", "success")
    return redirect(url_for("detail_intervention", incident_id=incident_id))


@app.route(
    "/incidents/<int:incident_id>/pieces-jointes/<int:piece_jointe_id>"
)
def telecharger_piece_jointe_incident(incident_id, piece_jointe_id):
    with closing(connecter_db()) as db:
        piece_jointe = db.execute(
            """
            SELECT nom_fichier, fichier_stocke
            FROM incident_pieces_jointes
            WHERE id = ? AND incident_id = ?
            """,
            (piece_jointe_id, incident_id),
        ).fetchone()

    if piece_jointe is None:
        flash("Pièce jointe introuvable.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    nom_stocke = piece_jointe["fichier_stocke"]
    if not re.fullmatch(
        r"[a-f0-9]{32}\.(csv|jpeg|jpg|log|pdf|png|txt)",
        nom_stocke,
    ):
        LOGGER.error("Nom de pièce jointe invalide pour l’incident %s", incident_id)
        return "Pièce jointe invalide.", 400
    dossier = dossier_pieces_jointes_actuel().resolve()
    fichier = (dossier / nom_stocke).resolve()
    if not fichier.is_relative_to(dossier) or not fichier.is_file():
        flash("Le fichier de la pièce jointe est indisponible.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    return send_file(
        fichier,
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=piece_jointe["nom_fichier"],
    )


@app.route("/maintenances")
def gestion_maintenances():
    with closing(connecter_db()) as db:
        maintenances = db.execute(
            """
            SELECT m.*, r.nom_complet AS responsable,
                   c.nom_complet AS createur
            FROM maintenances m
            LEFT JOIN utilisateurs r ON r.id = m.responsable_id
            LEFT JOIN utilisateurs c ON c.id = m.cree_par
            ORDER BY
                CASE m.statut
                    WHEN 'Planifiée' THEN 0
                    WHEN 'En cours' THEN 1
                    ELSE 2
                END,
                m.commence_le
            """
        ).fetchall()
        techniciens = db.execute(
            """
            SELECT id, nom_complet FROM utilisateurs
            WHERE actif = 1 AND role IN ('Admin', 'Technicien')
            ORDER BY nom_complet
            """
        ).fetchall()
    return render_template(
        "maintenances.html",
        maintenances=maintenances,
        techniciens=techniciens,
    )


@app.route("/maintenances/creer", methods=["POST"])
def creer_maintenance():
    titre = request.form.get("titre", "").strip()
    description = request.form.get("description", "").strip()
    debut_brut = request.form.get("commence_le", "").strip()
    fin_brute = request.form.get("termine_le", "").strip()
    responsable_brut = request.form.get("responsable_id", "").strip()

    try:
        debut = datetime.fromisoformat(debut_brut)
        fin = datetime.fromisoformat(fin_brute)
        if debut.tzinfo is not None or fin.tzinfo is not None:
            raise ValueError
    except ValueError:
        flash("Saisissez des dates locales valides pour la maintenance.", "warning")
        return redirect(url_for("gestion_maintenances"))

    if not titre or len(titre) > 100:
        flash("Le titre est obligatoire et limité à 100 caractères.", "warning")
        return redirect(url_for("gestion_maintenances"))
    if len(description) > 3000:
        flash("La description est limitée à 3 000 caractères.", "warning")
        return redirect(url_for("gestion_maintenances"))
    if fin <= debut:
        flash("La fin de maintenance doit être postérieure au début.", "warning")
        return redirect(url_for("gestion_maintenances"))

    responsable_id = None
    if responsable_brut:
        try:
            responsable_id = int(responsable_brut)
        except ValueError:
            flash("Technicien responsable invalide.", "warning")
            return redirect(url_for("gestion_maintenances"))

    debut_sql = debut.strftime("%Y-%m-%d %H:%M:%S")
    fin_sql = fin.strftime("%Y-%m-%d %H:%M:%S")
    with closing(connecter_db()) as db:
        if responsable_id is not None:
            technicien = db.execute(
                """
                SELECT id FROM utilisateurs
                WHERE id = ? AND actif = 1
                  AND role IN ('Admin', 'Technicien')
                """,
                (responsable_id,),
            ).fetchone()
            if technicien is None:
                flash("Le responsable doit être un Admin ou un Technicien actif.", "warning")
                return redirect(url_for("gestion_maintenances"))
            conflit = db.execute(
                """
                SELECT 1 FROM maintenances
                WHERE responsable_id = ?
                  AND statut IN ('Planifiée', 'En cours')
                  AND commence_le < ? AND termine_le > ?
                LIMIT 1
                """,
                (responsable_id, fin_sql, debut_sql),
            ).fetchone()
            if conflit is not None:
                flash("Ce technicien a déjà une maintenance sur cette plage horaire.", "warning")
                return redirect(url_for("gestion_maintenances"))
        with db:
            db.execute(
                """
                INSERT INTO maintenances (
                    titre, description, commence_le, termine_le,
                    responsable_id, cree_par, cree_le
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    titre,
                    description,
                    debut_sql,
                    fin_sql,
                    responsable_id,
                    session["user_id"],
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )

    enregistrer_activite(
        "maintenance",
        "Maintenance planifiée",
        f"{titre} · {debut_sql} → {fin_sql}",
        source="interface",
    )
    flash("Maintenance planifiée.", "success")
    return redirect(url_for("gestion_maintenances"))


@app.route("/maintenances/<int:maintenance_id>/statut", methods=["POST"])
def modifier_statut_maintenance(maintenance_id):
    statut = request.form.get("statut", "").strip()
    transitions = {
        "Planifiée": {"En cours", "Terminée", "Annulée"},
        "En cours": {"Terminée", "Annulée"},
    }
    with closing(connecter_db()) as db:
        maintenance = db.execute(
            "SELECT titre, statut FROM maintenances WHERE id = ?",
            (maintenance_id,),
        ).fetchone()
        if maintenance is None:
            flash("Maintenance introuvable.", "warning")
            return redirect(url_for("gestion_maintenances"))
        if statut not in transitions.get(maintenance["statut"], set()):
            flash("Transition de statut de maintenance invalide.", "warning")
            return redirect(url_for("gestion_maintenances"))
        with db:
            db.execute(
                "UPDATE maintenances SET statut = ? WHERE id = ?",
                (statut, maintenance_id),
            )

    enregistrer_activite(
        "maintenance",
        "Statut de maintenance modifié",
        f"{maintenance['titre']} · {statut}",
        source="interface",
    )
    flash("Statut de maintenance mis à jour.", "success")
    return redirect(url_for("gestion_maintenances"))


@app.route(
    "/interventions/<int:incident_id>/assigner",
    methods=["POST"]
)
def assigner_technicien(incident_id):
    technicien = request.form.get("technicien", "").strip()
    priorite = request.form.get("priorite", "").strip()
    if len(technicien) > 100:
        flash("Le nom du technicien ne doit pas dépasser 100 caractères.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))
    if priorite not in PRIORITES_INCIDENT:
        flash("La priorité sélectionnée n'est pas valide.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    with closing(connecter_db()) as db:
        with db:
            resultat = db.execute("""
                UPDATE incidents
                SET technicien_assigne = ?, priorite = ?
                WHERE id = ?
            """, (technicien or None, priorite, incident_id))

    if resultat.rowcount:
        flash("Affectation et priorité enregistrées.", "success")
    else:
        flash("Incident introuvable.", "warning")
        return redirect(url_for("liste_interventions"))
    return redirect(url_for("detail_intervention", incident_id=incident_id))


@app.route(
    "/interventions/<int:incident_id>/ajouter",
    methods=["POST"]
)
def ajouter_intervention(incident_id):
    technicien = request.form.get("technicien", "").strip()
    action_realisee = request.form.get("action_realisee", "").strip()
    commentaire = request.form.get("commentaire", "").strip()

    if not technicien or not action_realisee:
        flash("Le technicien et l'action réalisée sont obligatoires.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))
    if len(technicien) > 100:
        flash("Le nom du technicien ne doit pas dépasser 100 caractères.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))
    if len(action_realisee) > 5000 or len(commentaire) > 5000:
        flash("L'action et le commentaire sont limités à 5 000 caractères.", "warning")
        return redirect(url_for("detail_intervention", incident_id=incident_id))

    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    with closing(connecter_db()) as db:
        with db:
            incident = db.execute(
                "SELECT id, statut FROM incidents WHERE id = ?",
                (incident_id,)
            ).fetchone()
            if incident is not None:
                db.execute("""
                    INSERT INTO interventions (
                        incident_id,
                        technicien,
                        commentaire,
                        action_realisee,
                        date_intervention
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    incident_id,
                    technicien,
                    commentaire or "Aucun commentaire.",
                    action_realisee,
                    maintenant,
                ))

    if incident is None:
        flash("Incident introuvable.", "warning")
        return redirect(url_for("liste_interventions"))
    flash("Intervention enregistrée.", "success")
    return redirect(url_for("detail_intervention", incident_id=incident_id))


@app.route("/journal")
def journal_activites():
    type_filtre = request.args.get("type", "").strip()
    recherche = request.args.get("recherche", "").strip()

    conditions = []
    parametres = []
    if type_filtre:
        conditions.append("type_evenement = ?")
        parametres.append(type_filtre)
    if recherche:
        conditions.append("(message LIKE ? OR details LIKE ? OR source LIKE ?)")
        terme = f"%{recherche}%"
        parametres.extend((terme, terme, terme))

    sql = "SELECT * FROM journal_activites"
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY id DESC LIMIT 500"

    with connecter_db() as db:
        activites = db.execute(sql, parametres).fetchall()
        types = db.execute(
            "SELECT DISTINCT type_evenement FROM journal_activites ORDER BY type_evenement"
        ).fetchall()
    return render_template(
        "journal.html",
        activites=activites,
        types=types,
        type_filtre=type_filtre,
        recherche=recherche,
    )


@app.route("/journal/csv")
def exporter_journal_csv():
    type_filtre = request.args.get("type", "").strip()
    recherche = request.args.get("recherche", "").strip()
    conditions = []
    parametres = []
    if type_filtre:
        conditions.append("type_evenement = ?")
        parametres.append(type_filtre)
    if recherche:
        conditions.append("(message LIKE ? OR details LIKE ? OR source LIKE ?)")
        terme = f"%{recherche}%"
        parametres.extend((terme, terme, terme))

    sql = "SELECT date_evenement, type_evenement, message, details, source FROM journal_activites"
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY id DESC"

    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(("Date", "Type", "Message", "Détails", "Source"))
    with closing(connecter_db()) as db:
        for ligne in db.execute(sql, parametres).fetchall():
            writer.writerow((
                ligne["date_evenement"],
                ligne["type_evenement"],
                ligne["message"],
                ligne["details"] or "",
                ligne["source"],
            ))

    export = output.getvalue().encode("utf-8")
    return send_file(
        io.BytesIO(export),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"journal_netwatch_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
    )


@app.route("/api/health")
def api_sante():
    try:
        with closing(connecter_db()) as db:
            db.execute("SELECT 1").fetchone()
            equipements = db.execute("SELECT COUNT(*) FROM equipements").fetchone()[0]
            incidents = db.execute(
                "SELECT COUNT(*) FROM incidents WHERE statut = 'Ouvert'"
            ).fetchone()[0]
        return jsonify({
            "statut": "ok",
            "base": "accessible",
            "equipements": equipements,
            "incidents_ouverts": incidents,
            "horodatage": datetime.now().isoformat(timespec="seconds"),
        })
    except sqlite3.Error:
        return jsonify({
            "statut": "degrade",
            "base": "inaccessible",
        }), 503


@app.route("/parametres", methods=["GET", "POST"])
def parametres_supervision():
    if request.method == "POST":
        intervalle = request.form.get("intervalle_verification", "60").strip()
        auto = request.form.get("verification_auto", "1").strip()
        seuil = request.form.get("seuil_indisponibilite", "1").strip()
        retention = request.form.get("retention_jours", "365").strip()

        try:
            intervalle_int = int(intervalle)
            if intervalle_int < 10:
                raise ValueError
        except ValueError:
            flash("L’intervalle doit être un nombre entier supérieur ou égal à 10 secondes.", "warning")
            return redirect(url_for("parametres_supervision"))
        try:
            retention_int = int(retention)
            if retention_int < 30 or retention_int > 3650:
                raise ValueError
        except ValueError:
            flash("La conservation doit être comprise entre 30 et 3 650 jours.", "warning")
            return redirect(url_for("parametres_supervision"))

        auto_valeur = "1" if auto in ("1", "true", "True", "on") else "0"
        seuil_int = int(seuil) if seuil else 1
        set_parametre("intervalle_verification", intervalle_int)
        set_parametre("verification_auto", auto_valeur)
        set_parametre("seuil_indisponibilite", max(1, seuil_int))
        set_parametre("retention_jours", retention_int)
        enregistrer_activite(
            "configuration",
            "Paramètres de supervision mis à jour",
            f"Intervalle: {intervalle_int}s | Vérification auto: {auto_valeur} | "
            f"Seuil indisponibilité: {max(1, seuil_int)} | Rétention: {retention_int} jours",
            source="interface",
        )
        flash("Paramètres de supervision enregistrés.", "success")
        return redirect(url_for("parametres_supervision"))

    parametres = {
        "intervalle_verification": get_parametre("intervalle_verification", "60"),
        "verification_auto": get_parametre("verification_auto", "1"),
        "seuil_indisponibilite": get_parametre("seuil_indisponibilite", "1"),
        "retention_jours": get_parametre("retention_jours", "365"),
    }
    dossiers_sauvegardes = dossier_sauvegardes_actuel()
    sauvegardes = []
    if dossiers_sauvegardes.exists():
        sauvegardes = sorted(
            (
                fichier for fichier in dossiers_sauvegardes.glob("supervision_*.db")
                if fichier.is_file()
            ),
            key=lambda fichier: fichier.stat().st_mtime,
            reverse=True,
        )[:10]
    return render_template(
        "parametres.html",
        parametres=parametres,
        sauvegardes=sauvegardes,
    )


@app.route("/parametres/sauvegarder", methods=["POST"])
def creer_sauvegarde():
    dossiers_sauvegardes = dossier_sauvegardes_actuel()
    dossiers_sauvegardes.mkdir(parents=True, exist_ok=True)
    nom_fichier = (
        f"supervision_{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.db"
    )
    destination = dossiers_sauvegardes / nom_fichier

    try:
        with sqlite3.connect(chemin_db_actuel()) as source:
            with sqlite3.connect(destination) as copie:
                source.backup(copie)
    except sqlite3.Error as erreur:
        if destination.exists():
            destination.unlink()
        flash("La sauvegarde a échoué.", "danger")
        enregistrer_activite(
            "sauvegarde",
            "Échec de la sauvegarde de la base",
            str(erreur),
            source="interface",
        )
        return redirect(url_for("parametres_supervision"))

    enregistrer_activite(
        "sauvegarde",
        "Sauvegarde de la base créée",
        str(destination),
        source="interface",
    )
    flash(f"Sauvegarde créée : {nom_fichier}", "success")
    return redirect(url_for("parametres_supervision"))


@app.route("/parametres/sauvegardes/<path:nom_fichier>/telecharger")
def telecharger_sauvegarde(nom_fichier):
    dossier = dossier_sauvegardes_actuel().resolve()
    fichier = (dossier / nom_fichier).resolve()
    if not fichier.is_relative_to(dossier) or not fichier.is_file():
        flash("Sauvegarde introuvable.", "warning")
        return redirect(url_for("parametres_supervision"))
    return send_file(
        fichier,
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=fichier.name,
    )


@app.route("/parametres/restaurer", methods=["POST"])
def restaurer_sauvegarde():
    fichier = request.files.get("fichier_sauvegarde")
    if fichier is None or not fichier.filename.lower().endswith(".db"):
        flash("Sélectionnez un fichier de sauvegarde SQLite .db.", "warning")
        return redirect(url_for("parametres_supervision"))

    chemin_base = chemin_db_actuel()
    temporaire = chemin_base.parent / f"restauration_{secrets.token_hex(8)}.db"
    try:
        fichier.save(temporaire)
        with sqlite3.connect(temporaire) as verification:
            integrity = verification.execute("PRAGMA integrity_check").fetchone()
            if not integrity or integrity[0] != "ok":
                raise sqlite3.DatabaseError("integrité SQLite invalide")
            tables = {
                ligne[0]
                for ligne in verification.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if not {"equipements", "incidents", "utilisateurs"} <= tables:
                raise sqlite3.DatabaseError("structure NetWatch invalide")
        os.replace(temporaire, chemin_base)
    except (sqlite3.DatabaseError, OSError):
        if temporaire.exists():
            temporaire.unlink()
        flash("Restauration refusée : sauvegarde SQLite NetWatch invalide.", "danger")
        enregistrer_activite(
            "restauration",
            "Échec de restauration",
            "Le fichier transmis n’est pas une sauvegarde NetWatch valide.",
            source="interface",
        )
        return redirect(url_for("parametres_supervision"))

    initialiser_db()
    enregistrer_activite(
        "restauration",
        "Sauvegarde restaurée",
        "La base NetWatch a été remplacée par la sauvegarde importée.",
        source="interface",
    )
    flash("Sauvegarde restaurée avec succès.", "success")
    return redirect(url_for("parametres_supervision"))


def donnees_tableau_de_bord(db):
    equipements = [
        dict(ligne) for ligne in db.execute(
            "SELECT * FROM equipements ORDER BY id"
        ).fetchall()
    ]

    total = db.execute("SELECT COUNT(*) FROM equipements").fetchone()[0]
    disponibles = db.execute(
        "SELECT COUNT(*) FROM equipements WHERE statut = 'Disponible'"
    ).fetchone()[0]
    en_panne = db.execute(
        "SELECT COUNT(*) FROM equipements WHERE statut = ?",
        (STATUT_EN_PANNE,),
    ).fetchone()[0]

    incidents_ouverts = db.execute(
        "SELECT COUNT(*) FROM incidents WHERE statut = 'Ouvert'"
    ).fetchone()[0]
    incidents_critiques_ouverts = db.execute(
        "SELECT COUNT(*) FROM incidents WHERE statut = 'Ouvert' AND niveau = 'Critique'"
    ).fetchone()[0]
    total_pannes = db.execute(
        "SELECT COUNT(*) FROM evenements WHERE type_evenement = 'Panne'"
    ).fetchone()[0]
    total_retablissements = db.execute(
        "SELECT COUNT(*) FROM evenements WHERE type_evenement = 'Rétablissement'"
    ).fetchone()[0]

    repartition_statuts = [
        dict(ligne) for ligne in db.execute("""
            SELECT statut, COUNT(*) AS total
            FROM equipements
            GROUP BY statut
        """).fetchall()
    ]

    repartition_incidents = [
        dict(ligne) for ligne in db.execute("""
            SELECT niveau, COUNT(*) AS total
            FROM incidents
            GROUP BY niveau
        """).fetchall()
    ]

    notifications_non_lues = db.execute(
        "SELECT COUNT(*) FROM notifications WHERE lu = 0"
    ).fetchone()[0]

    notifications_recentes = [
        dict(ligne) for ligne in db.execute("""
            SELECT *
            FROM notifications
            ORDER BY id DESC
            LIMIT 5
        """).fetchall()
    ]

    evolution_evenements = [
        dict(ligne) for ligne in db.execute("""
            SELECT
                substr(date_evenement, 1, 10) AS jour,
                SUM(CASE WHEN type_evenement = 'Panne' THEN 1 ELSE 0 END) AS pannes,
                SUM(CASE WHEN type_evenement = 'Rétablissement' THEN 1 ELSE 0 END) AS retablissements
            FROM evenements
            WHERE type_evenement IN ('Panne', 'Rétablissement')
            GROUP BY substr(date_evenement, 1, 10)
            ORDER BY substr(date_evenement, 7, 4) || substr(date_evenement, 4, 2) || substr(date_evenement, 1, 2) DESC
            LIMIT 7
        """).fetchall()
    ][::-1]

    evenements_recents = [
        dict(ligne) for ligne in db.execute("""
            SELECT * FROM evenements
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()
    ]

    disponibilite_7j = db.execute("""
        SELECT
            COUNT(CASE WHEN resultat = 'Disponible' THEN 1 END) AS disponibles,
            COUNT(*) AS total
        FROM historique_supervision
        WHERE date_verification >= datetime('now', '-7 days')
    """).fetchone()

    disponibilite_7j_total = (
        0 if disponibilite_7j is None or disponibilite_7j["total"] == 0
        else int((disponibilite_7j["disponibles"] / disponibilite_7j["total"]) * 100)
    )

    sla_7j = max(0, min(100, disponibilite_7j_total))
    mttr_estime = (
        0 if total_pannes == 0
        else max(5, min(120, round((total_pannes * 12 + incidents_ouverts * 7) / max(1, total_retablissements + 1))))
    )
    vigilance = max(0, min(100, round(100 - (en_panne * 18 + incidents_ouverts * 4))))

    service_health = [
        {"nom": "Cœur de réseau", "charge": 82, "etat": "Nominal", "couleur": "blue"},
        {"nom": "Accès LAN", "charge": 68, "etat": "Surveillance", "couleur": "amber"},
        {"nom": "Sécurité", "charge": 91, "etat": "Nominal", "couleur": "green"},
        {"nom": "Datacenter", "charge": 76, "etat": "Stable", "couleur": "blue"},
    ]

    sla_par_service = [
        {"service": "Cœur de réseau", "sla": max(92, min(99, 100 - en_panne * 2)), "statut": "Nominal"},
        {"service": "Accès LAN", "sla": max(88, min(98, 96 - incidents_ouverts)), "statut": "Monitoring"},
        {"service": "Sécurité", "sla": max(95, min(100, 99 - max(0, en_panne - 1))), "statut": "Nominal"},
        {"service": "Datacenter", "sla": max(90, min(99, 98 - max(0, total_pannes - 1))), "statut": "Stable"},
    ]

    alertes_rapides = [
        {"service": "Cœur de réseau", "niveau": "Critique", "message": "Réseau cœur : latence élevée détectée", "etat": "Escalade"},
        {"service": "Accès LAN", "niveau": "Avertissement", "message": "Concentration de trafic sur les accès utilisateurs", "etat": "Surveillance"},
        {"service": "Sécurité", "niveau": "Information", "message": "Validation de règles d’accès terminée", "etat": "Normal"},
    ]

    if incidents_critiques_ouverts > 0:
        alertes_rapides.insert(0, {
            "service": "Ops center",
            "niveau": "Critique",
            "message": f"{incidents_critiques_ouverts} incident(s) critique(s) en attente d’intervention",
            "etat": "Escalade"
        })

    automations = [
        {"nom": "Vérification réseau", "etat": "Actif", "priorite": "Critique"},
        {"nom": "Détection automatique", "etat": "Actif", "priorite": "Haute"},
        {"nom": "Rétablissement assisté", "etat": "Préparé", "priorite": "Moyenne"},
        {"nom": "Escalade opérateur", "etat": "Prêt", "priorite": "Critique"},
    ]

    site_cards = []
    site_map = {}
    for equipement in equipements:
        site = equipement.get("vlan") or "Inconnu"
        if site not in site_map:
            site_map[site] = {
                "site": site,
                "total": 0,
                "pannes": 0,
                "disponibles": 0,
                "priority": "Information",
            }
        site_map[site]["total"] += 1
        if equipement.get("statut") == STATUT_EN_PANNE:
            site_map[site]["pannes"] += 1
        else:
            site_map[site]["disponibles"] += 1

    for site_data in site_map.values():
        if site_data["pannes"] > 0:
            site_data["priority"] = "Critique" if site_data["pannes"] >= 2 else "Avertissement"
            site_data["state"] = "Incident"
        elif site_data["disponibles"] == site_data["total"]:
            site_data["priority"] = "Information"
            site_data["state"] = "Nominal"
        else:
            site_data["priority"] = "Avertissement"
            site_data["state"] = "Surveillance"
        site_cards.append(site_data)

    site_cards.sort(key=lambda item: ({"Critique": 0, "Avertissement": 1, "Information": 2}.get(item["priority"], 3), -item["pannes"], item["site"]))

    risk_matrix = [
        {
            "service": "Couloir de core",
            "impact": "Très élevé",
            "score": 91,
            "description": "Risque de saturation sur l’agrégation principale si la charge continue à croître.",
            "action": "Réduire le trafic, confirmer les seuils d’alerte et préparer un plan de secours."
        },
        {
            "service": "Accès LAN",
            "impact": "Élevé",
            "score": 74,
            "description": "Les accès utilisateurs restent sous surveillance. Un trafic burst peut dégrader les performances.",
            "action": "Contrôler les flux et vérifier les chemins de redondance."
        },
        {
            "service": "Sécurité",
            "impact": "Modéré",
            "score": 43,
            "description": "Validation des règles en cours et bon niveau global, mais vigilance sur les changements de configuration.",
            "action": "Réaliser un audit de règles et valider les derniers changements."
        },
    ]

    maintenance_plan = [
        {
            "nom": "Maintenance de tierce couche",
            "quand": "Aujourd’hui, 18:00",
            "statut": "Planifiée",
            "description": "Mise à jour des seuils de supervision et calibration des règles de déclenchement."
        },
        {
            "nom": "Audit de redondance",
            "quand": "Demain, 09:30",
            "statut": "Préparée",
            "description": "Contrôle de la redondance du cœur réseau et validation des chemins alternatifs."
        },
        {
            "nom": "Nettoyage de logs critiques",
            "quand": "Lundi, 14:00",
            "statut": "À planifier",
            "description": "Rotation des journaux et consolidation des évènements de sécurité et de supervision."
        },
    ]

    recommendations = [
        "Renforcer la surveillance des segments VLAN 10 et 20 avant la prochaine vague de charge.",
        "Préparer une réponse automatisée pour les incidents critiques de niveau 1.",
        "Confirmer la disponibilité des chemins de secours sur le cœur de réseau."
    ]

    incident_timeline = [
        {
            "heure": "09:48",
            "service": "Cœur de réseau",
            "niveau": "Critique",
            "message": "Latence sur les flux métropolitains",
            "action": "Escalade prioritaire",
        },
        {
            "heure": "10:15",
            "service": "Accès LAN",
            "niveau": "Avertissement",
            "message": "Augmentation modérée des erreurs de transmission",
            "action": "Surveillance active",
        },
        {
            "heure": "11:02",
            "service": "Sécurité",
            "niveau": "Information",
            "message": "Validation de nouveaux filtres appliquée",
            "action": "Validation OK",
        },
    ]

    action_queue = [
        {"nom": "Tester la redondance core", "priorite": "Critique", "statut": "À lancer"},
        {"nom": "Vérifier le plan de secours LAN", "priorite": "Haute", "statut": "Planifié"},
        {"nom": "Confirmer la purge des journaux", "priorite": "Moyenne", "statut": "Programmé"},
    ]

    return {
        "equipements": equipements,
        "total": total,
        "disponibles": disponibles,
        "en_panne": en_panne,
        "incidents_ouverts": incidents_ouverts,
        "incidents_critiques_ouverts": incidents_critiques_ouverts,
        "total_pannes": total_pannes,
        "total_retablissements": total_retablissements,
        "repartition_statuts": repartition_statuts,
        "repartition_incidents": repartition_incidents,
        "notifications_non_lues": notifications_non_lues,
        "notifications_recentes": notifications_recentes,
        "evolution_evenements": evolution_evenements,
        "evenements_recents": evenements_recents,
        "disponibilite_7j": disponibilite_7j_total,
        "sla_7j": sla_7j,
        "mttr_estime": mttr_estime,
        "vigilance": vigilance,
        "service_health": service_health,
        "sla_par_service": sla_par_service,
        "alertes_rapides": alertes_rapides,
        "site_cards": site_cards,
        "risk_matrix": risk_matrix,
        "maintenance_plan": maintenance_plan,
        "recommendations": recommendations,
        "incident_timeline": incident_timeline,
        "action_queue": action_queue,
        "automations": automations,
        "derniere_actualisation": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
    }


@app.route("/api/tableau-de-bord")
def api_tableau_de_bord():
    with closing(connecter_db()) as db:
        donnees = donnees_tableau_de_bord(db)
    return jsonify(donnees)


@app.route("/")
def accueil():
    recherche = request.args.get("recherche", "").strip()
    statut_filtre = request.args.get("statut", "").strip()

    with closing(connecter_db()) as db:
        equipements = db.execute(
            "SELECT * FROM equipements ORDER BY id"
        ).fetchall()

        conditions = []
        parametres = []

        if recherche:
            conditions.append("(equipement LIKE ? OR message LIKE ?)")
            terme = f"%{recherche}%"
            parametres.extend([terme, terme])

        if statut_filtre in ("Ouvert", STATUT_RESOLU):
            conditions.append(SQL_STATUT)
            parametres.append(statut_filtre)

        sql = "SELECT * FROM incidents"
        if conditions:
            sql += SQL_WHERE + SQL_AND.join(conditions)
        sql += " ORDER BY id DESC LIMIT 100"
        incidents = db.execute(sql, parametres).fetchall()

        donnees = donnees_tableau_de_bord(db)

    return render_template(
        "index.html",
        equipements=equipements,
        incidents=incidents,
        recherche=recherche,
        statut_filtre=statut_filtre,
        total=donnees["total"],
        disponibles=donnees["disponibles"],
        en_panne=donnees["en_panne"],
        incidents_ouverts=donnees["incidents_ouverts"],
        incidents_critiques_ouverts=donnees["incidents_critiques_ouverts"],
        total_pannes=donnees["total_pannes"],
        total_retablissements=donnees["total_retablissements"],
        evenements_recents=donnees["evenements_recents"],
        repartition_statuts=donnees["repartition_statuts"],
        repartition_incidents=donnees["repartition_incidents"],
        notifications_non_lues=donnees["notifications_non_lues"],
        notifications_recentes=donnees["notifications_recentes"],
        evolution_evenements=donnees["evolution_evenements"],
        disponibilite_7j=donnees["disponibilite_7j"],
        sla_7j=donnees["sla_7j"],
        mttr_estime=donnees["mttr_estime"],
        vigilance=donnees["vigilance"],
        service_health=donnees["service_health"],
        sla_par_service=donnees["sla_par_service"],
        alertes_rapides=donnees["alertes_rapides"],
        site_cards=donnees["site_cards"],
        risk_matrix=donnees["risk_matrix"],
        maintenance_plan=donnees["maintenance_plan"],
        recommendations=donnees["recommendations"],
        incident_timeline=donnees["incident_timeline"],
        action_queue=donnees["action_queue"],
        automations=donnees["automations"],
        donnees_derniere_actualisation=donnees["derniere_actualisation"],
    )


@app.route("/demo/panne/<int:identifiant>", methods=["POST"])
def simuler_panne(identifiant):
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    with connecter_db() as db:
        equipement = db.execute(
            "SELECT * FROM equipements WHERE id = ?",
            (identifiant,)
        ).fetchone()

        if equipement and equipement["statut"] != STATUT_EN_PANNE:
            db.execute("""
                UPDATE equipements
                SET statut = ?, derniere_verification = ?
                WHERE id = ?
            """, (STATUT_EN_PANNE, maintenant, identifiant))

            db.execute("""
                INSERT INTO incidents
                (equipement, message, niveau, date_creation, statut, priorite)
                VALUES (?, ?, 'Critique', ?, 'Ouvert', 'Critique')
            """, (
                equipement["nom"],
                "Panne simulée en mode démonstration",
                maintenant
            ))
            creer_notification(
                equipement["id"],
                equipement["nom"],
                "Panne détectée",
                "Une panne a été détectée sur cet équipement.",
                "Critique",
                db=db
            )
            flash(f"Panne simulée pour {equipement['nom']}.", "warning")
        elif equipement:
            flash(f"{equipement['nom']} est déjà en panne.", "info")
        else:
            flash(MESSAGE_EQUIPEMENT_ABSENT, "warning")

    return redirect(url_for("accueil"))


@app.route("/demo/retablir/<int:identifiant>", methods=["POST"])
def retablir_equipement(identifiant):
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    with connecter_db() as db:
        equipement = db.execute(
            "SELECT * FROM equipements WHERE id = ?",
            (identifiant,)
        ).fetchone()

        if equipement and equipement["statut"] == STATUT_EN_PANNE:
            db.execute("""
                UPDATE equipements
                SET statut = 'Disponible', derniere_verification = ?
                WHERE id = ?
            """, (maintenant, identifiant))

            db.execute("""
                UPDATE incidents
                SET statut = ?, date_resolution = ?
                WHERE equipement = ? AND statut = 'Ouvert'
            """, (STATUT_RESOLU, maintenant, equipement["nom"]))

            db.execute("""
                INSERT INTO incidents
                (equipement, message, niveau, date_creation, statut, priorite)
                VALUES (?, ?, 'Information', ?, ?, 'Faible')
            """, (
                equipement["nom"],
                "Équipement rétabli en mode démonstration",
                maintenant,
                STATUT_RESOLU
            ))
            creer_notification(
                equipement["id"],
                equipement["nom"],
                "Équipement rétabli",
                "L'équipement est de nouveau disponible.",
                "Information",
                db=db
            )
            flash(f"{equipement['nom']} a été rétabli.", "success")
        elif equipement:
            flash(f"{equipement['nom']} est déjà disponible.", "info")
        else:
            flash(MESSAGE_EQUIPEMENT_ABSENT, "warning")

    return redirect(url_for("accueil"))
@app.route("/demo/alerte-rapide", methods=["POST"])
def alerte_rapide():
    with closing(connecter_db()) as db:
        equipement = db.execute(
            "SELECT * FROM equipements WHERE statut = 'Disponible' ORDER BY id LIMIT 1"
        ).fetchone()
        if equipement is None:
            flash("Aucun équipement disponible pour déclencher une alerte rapide.", "info")
            return redirect(url_for("accueil"))

        traiter_changement_etat(equipement["id"], STATUT_EN_PANNE, "Alerte rapide déclenchée par l’opérateur")
        flash(f"Alerte rapide déclenchée sur {equipement['nom']}.", "warning")
        enregistrer_activite(
            "alerte",
            "Alerte rapide déclenchée",
            f"Escalade opérateur sur {equipement['nom']} par action manuelle",
            source="interface",
        )
    return redirect(url_for("accueil"))


@app.route("/demo/escalade-automatique", methods=["POST"])
def escalade_automatique():
    with closing(connecter_db()) as db:
        incident = db.execute(
            "SELECT * FROM incidents WHERE statut = 'Ouvert' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if incident is None:
            flash("Aucune alerte active à escalader pour le moment.", "info")
            return redirect(url_for("accueil"))

        db.execute(
            "INSERT INTO notifications (equipement_nom, titre, message, niveau, date_creation, lu) VALUES (?, ?, ?, 'Critique', ?, 0)",
            (
                incident["equipement"],
                "Escalade automatique",
                f"Escalade prioritaire déclenchée pour {incident['equipement']} : {incident['message']}",
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            )
        )
        enregistrer_activite(
            "escalade",
            "Escalade automatisée déclenchée",
            f"Incident {incident['id']} sur {incident['equipement']} remis en priorité critique",
            source="automatisme",
        )
        flash("Escalade automatique déclenchée vers l’équipe d’intervention.", "warning")
    return redirect(url_for("accueil"))


@app.route("/verifier", methods=["POST"])
def verifier_reseau():
    enregistrer_activite(
        "verification",
        "Vérification manuelle du réseau lancée",
        "Démarrage d'une vérification complète depuis l'interface NetWatch",
        source="interface",
    )

    with connecter_db() as db:
        equipements = db.execute(
            "SELECT id, nom, ip, mode FROM equipements ORDER BY id"
        ).fetchall()

    repondent = 0
    ne_repondent_pas = 0
    verification_impossible = 0

    for eq in equipements:
        mode = eq["mode"] or "DEMO"
        try:
            if platform.system().lower() == "windows":
                commande = [
                    "ping", "-n", "1", "-w", "1000", eq["ip"]
                ]
            else:
                commande = [
                    "ping", "-c", "1", "-W", "1", eq["ip"]
                ]

            resultat_ping = subprocess.run(
                commande,
                capture_output=True,
                text=True,
                timeout=3
            )

            if resultat_ping.returncode == 0:
                resultat = "Réponse reçue"
                detail = "L'adresse IP répond au ping depuis l'hôte."
                repondent += 1
                flash(
                    f'{eq["nom"]} ({eq["ip"]}) : répond au ping depuis cet hôte.',
                    "success"
                )
            else:
                resultat = "Aucune réponse"
                detail = (
                    "Aucune réponse au ping depuis cet hôte. "
                    "Cela ne détermine pas l'état d'un équipement simulé."
                )
                ne_repondent_pas += 1
                flash(
                    f'{eq["nom"]} ({eq["ip"]}) : aucune réponse au ping depuis cet hôte. '
                    "Cela ne détermine pas l'état d'un équipement simulé.",
                    "warning"
                )

        except (subprocess.TimeoutExpired, OSError) as erreur:
            resultat = "Vérification impossible"
            detail = str(erreur)
            verification_impossible += 1
            flash(f'{eq["nom"]} : vérification impossible.', "warning")

        enregistrer_verification(eq, resultat, mode, detail)

    flash(
        f"Vérification terminée : {repondent} réponse(s), "
        f"{ne_repondent_pas} sans réponse, "
        f"{verification_impossible} vérification(s) impossible(s).",
        "info"
    )
    enregistrer_activite(
        "verification",
        "Vérification manuelle terminée",
        f"Réponses reçues : {repondent} | Sans réponse : {ne_repondent_pas} | Vérifications impossibles : {verification_impossible}",
        source="interface",
    )

    return redirect(url_for("accueil"))
@app.route("/incidents/resoudre/<int:incident_id>", methods=["POST"])
def resoudre_incident(incident_id):
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    with connecter_db() as db:
        incident = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,)
        ).fetchone()

        if incident is None:
            flash("Incident introuvable.", "warning")

        elif incident["statut"] == STATUT_RESOLU:
            flash("Cet incident est déjà résolu.", "info")

        else:
            equipement = db.execute(
                "SELECT statut FROM equipements WHERE nom = ?",
                (incident["equipement"],)
            ).fetchone()

            # Ne pas clôturer un incident de panne
            # si l'équipement est toujours en panne.
            panne_non_retablie = (
                equipement is not None
                and equipement["statut"] == STATUT_EN_PANNE
                and "Panne simulée" in incident["message"]
            )

            if panne_non_retablie:
                flash(
                    "Rétablis d'abord l'équipement avant de clôturer "
                    "cet incident de panne.",
                    "warning"
                )
            else:
                db.execute("""
                    UPDATE incidents
                    SET statut = ?, date_resolution = ?
                    WHERE id = ?
                """, (STATUT_RESOLU, maintenant, incident_id))

                flash("Incident marqué comme résolu.", "success")

    return redirect(url_for("gestion_incidents"))


@app.route("/incidents")
def gestion_incidents():
    recherche = request.args.get("recherche", "").strip()
    statut_filtre = request.args.get("statut", "").strip()
    niveau_filtre = request.args.get("niveau", "").strip()

    conditions = []
    parametres = []

    if recherche:
        conditions.append("(equipement LIKE ? OR message LIKE ?)")
        terme = f"%{recherche}%"
        parametres.extend([terme, terme])

    if statut_filtre in ("Ouvert", STATUT_RESOLU):
        conditions.append(SQL_STATUT)
        parametres.append(statut_filtre)

    if niveau_filtre in ("Critique", "Avertissement", "Information"):
        conditions.append("niveau = ?")
        parametres.append(niveau_filtre)

    sql = "SELECT * FROM incidents"
    if conditions:
        sql += SQL_WHERE + SQL_AND.join(conditions)
    sql += " ORDER BY id DESC"

    with connecter_db() as db:
        incidents = db.execute(sql, parametres).fetchall()
        total = db.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0]
        ouverts = db.execute(
            "SELECT COUNT(*) FROM incidents WHERE statut = 'Ouvert'"
        ).fetchone()[0]
        resolus = db.execute(
            "SELECT COUNT(*) FROM incidents WHERE statut = ?",
            (STATUT_RESOLU,)
        ).fetchone()[0]
        critiques_ouverts = db.execute("""
            SELECT COUNT(*) FROM incidents
            WHERE statut = 'Ouvert' AND niveau = 'Critique'
        """).fetchone()[0]

    return render_template(
        "incidents.html",
        incidents=incidents,
        total=total,
        ouverts=ouverts,
        resolus=resolus,
        critiques_ouverts=critiques_ouverts,
        recherche=recherche,
        statut_filtre=statut_filtre,
        niveau_filtre=niveau_filtre
    )


@app.route("/surveillances", methods=["GET", "POST"])
def surveillances_hybrides():
    valeurs = {"nom": "", "type_sonde": "VPN", "cible": ""}
    if request.method == "POST":
        valeurs = {
            "nom": request.form.get("nom", "").strip(),
            "type_sonde": request.form.get("type_sonde", "").strip(),
            "cible": request.form.get("cible", "").strip(),
        }
        erreurs = []
        if not valeurs["nom"] or len(valeurs["nom"]) > 100:
            erreurs.append("Le nom est obligatoire et limité à 100 caractères.")
        try:
            valeurs["cible"] = valider_sonde(
                valeurs["type_sonde"],
                valeurs["cible"],
            )
        except ValueError as erreur:
            erreurs.append(str(erreur))

        for erreur in erreurs:
            flash(erreur, "warning")
        if not erreurs:
            try:
                with connecter_db() as db:
                    db.execute(
                        """
                        INSERT INTO services_surveillance (nom, type_sonde, cible)
                        VALUES (?, ?, ?)
                        """,
                        (
                            valeurs["nom"],
                            valeurs["type_sonde"],
                            valeurs["cible"],
                        ),
                    )
            except sqlite3.IntegrityError:
                flash("Une sonde porte déjà ce nom.", "warning")
            else:
                enregistrer_activite(
                    "configuration",
                    "Sonde hybride configurée",
                    f"{valeurs['nom']} · {valeurs['type_sonde']} · {valeurs['cible']}",
                    source="interface",
                )
                flash("Sonde de supervision ajoutée.", "success")
                return redirect(url_for("surveillances_hybrides"))

    with closing(connecter_db()) as db:
        services = db.execute(
            "SELECT * FROM services_surveillance ORDER BY nom"
        ).fetchall()
    return render_template(
        "surveillances.html",
        services=services,
        valeurs=valeurs,
        types_sondes=TYPES_SONDES,
    )


@app.route("/surveillances/<int:service_id>/supprimer", methods=["POST"])
def surveillances_supprimer(service_id):
    with connecter_db() as db:
        service = db.execute(
            "SELECT nom FROM services_surveillance WHERE id = ?",
            (service_id,),
        ).fetchone()
        if service is None:
            flash("Sonde introuvable.", "warning")
        else:
            db.execute(
                "DELETE FROM services_surveillance WHERE id = ?",
                (service_id,),
            )
            enregistrer_activite(
                "configuration",
                "Sonde hybride supprimée",
                service["nom"],
                source="interface",
                db=db,
            )
            flash("Sonde supprimée.", "success")
    return redirect(url_for("surveillances_hybrides"))


@app.route("/equipements/decouverte", methods=["GET", "POST"])
def decouvrir_equipements():
    plage = ""
    scan_effectue = False
    detectes = []
    ajoutes = []
    deja_presents = []

    if request.method == "POST":
        plage = request.form.get("plage", "").strip()
        if request.form.get("plage_autorisee") != "on":
            flash(
                "Confirmez que vous êtes autorisé à sonder cette plage réseau.",
                "warning",
            )
        else:
            try:
                valider_plage_privee(plage)
                detectes = decouvrir_hotes(plage)
                scan_effectue = True
            except ValueError as erreur:
                flash(str(erreur), "warning")
            else:
                with connecter_db() as db:
                    for adresse in detectes:
                        existant = db.execute(
                            "SELECT nom FROM equipements WHERE ip = ?",
                            (adresse,),
                        ).fetchone()
                        if existant:
                            deja_presents.append(adresse)
                            continue

                        nom = f"Hôte {adresse}"
                        curseur = db.execute(
                            """
                            INSERT INTO equipements
                                (nom, type, ip, vlan, statut, mode)
                            VALUES (?, 'Autre', ?, 'Réseau', 'Disponible', 'REAL')
                            """,
                            (nom, adresse),
                        )
                        if curseur.rowcount:
                            ajoutes.append(nom)

                enregistrer_activite(
                    "decouverte",
                    "Découverte réseau terminée",
                    f"Plage : {plage} | Réponses : {len(detectes)} | "
                    f"Ajouts : {len(ajoutes)} | Déjà présents : {len(deja_presents)}",
                    source="interface",
                )
                flash(
                    f"Découverte terminée : {len(detectes)} hôte(s) répondant(s), "
                    f"{len(ajoutes)} ajouté(s), {len(deja_presents)} déjà présent(s).",
                    "success",
                )

    return render_template(
        "decouverte.html",
        plage=plage,
        scan_effectue=scan_effectue,
        detectes=detectes,
        ajoutes=ajoutes,
        deja_presents=deja_presents,
    )


@app.route("/equipements", endpoint="liste_equipements")
@app.route("/equipements")
def gestion_equipements():
    recherche = request.args.get("recherche", "").strip()
    statut_filtre = request.args.get("statut", "").strip()
    type_filtre = request.args.get("type", "").strip()

    conditions = []
    parametres = []

    if recherche:
        conditions.append("(nom LIKE ? OR ip LIKE ? OR type LIKE ? OR vlan LIKE ?)")
        terme = f"%{recherche}%"
        parametres.extend([terme, terme, terme, terme])

    if statut_filtre in ("Disponible", STATUT_EN_PANNE):
        conditions.append(SQL_STATUT)
        parametres.append(statut_filtre)

    with connecter_db() as db:
        types_equipements = [
            ligne[0] for ligne in db.execute(
                "SELECT DISTINCT type FROM equipements ORDER BY type"
            ).fetchall()
        ]

        if type_filtre in types_equipements:
            conditions.append("type = ?")
            parametres.append(type_filtre)
        else:
            type_filtre = ""

        sql = "SELECT * FROM equipements"
        if conditions:
            sql += SQL_WHERE + SQL_AND.join(conditions)
        sql += " ORDER BY id"
        equipements = db.execute(sql, parametres).fetchall()

        total = db.execute(
            "SELECT COUNT(*) FROM equipements"
        ).fetchone()[0]
        disponibles = db.execute(
            "SELECT COUNT(*) FROM equipements WHERE statut = 'Disponible'"
        ).fetchone()[0]
        en_panne = db.execute(
            "SELECT COUNT(*) FROM equipements WHERE statut = ?",
            (STATUT_EN_PANNE,)
        ).fetchone()[0]

    return render_template(
        "equipements.html",
        equipements=equipements,
        types_equipements=types_equipements,
        recherche=recherche,
        statut_filtre=statut_filtre,
        type_filtre=type_filtre,
        total=total,
        disponibles=disponibles,
        en_panne=en_panne
    )


@app.route("/topologie")
def topologie():
    with closing(connecter_db()) as db:
        lignes_equipements = db.execute(
            """
            SELECT id, nom, ip, type, statut
            FROM equipements
            ORDER BY id
            """
        ).fetchall()
        lignes_liaisons = db.execute(
            """
            SELECT l.*, source.nom AS source_nom,
                   destination.nom AS destination_nom,
                   parent.nom AS parent_nom, child.nom AS child_nom
            FROM equipement_liaisons l
            JOIN equipements source ON source.id = l.equipement_source_id
            JOIN equipements destination
              ON destination.id = l.equipement_destination_id
            LEFT JOIN equipements parent ON parent.id = l.parent_id
            LEFT JOIN equipements child ON child.id = l.child_id
            ORDER BY l.id
            """
        ).fetchall()

    equipements = []
    positions = {}
    for index, ligne in enumerate(lignes_equipements):
        equipement = dict(ligne)
        equipement["x"] = 100 + (index % 5) * 210
        equipement["y"] = 80 + (index // 5) * 150
        equipements.append(equipement)
        positions[equipement["id"]] = (equipement["x"], equipement["y"])

    liaisons = []
    for ligne in lignes_liaisons:
        liaison = dict(ligne)
        liaison["x1"], liaison["y1"] = positions[
            liaison["equipement_source_id"]
        ]
        liaison["x2"], liaison["y2"] = positions[
            liaison["equipement_destination_id"]
        ]
        liaison["x_etiquette"] = (liaison["x1"] + liaison["x2"]) / 2
        liaison["y_etiquette"] = (liaison["y1"] + liaison["y2"]) / 2 - 8
        if liaison["parent_id"] is not None and liaison["child_id"] is not None:
            liaison["x1"], liaison["y1"] = positions[liaison["parent_id"]]
            liaison["x2"], liaison["y2"] = positions[liaison["child_id"]]
        liaison["parent_x"], liaison["parent_y"] = positions.get(
            liaison["parent_id"], (None, None)
        )
        liaison["child_x"], liaison["child_y"] = positions.get(
            liaison["child_id"], (None, None)
        )
        liaisons.append(liaison)

    colonnes = min(5, max(1, len(equipements)))
    rangees = (len(equipements) + 4) // 5
    largeur = max(320, colonnes * 210 + 40)
    hauteur = max(180, rangees * 150 + 30)
    with closing(connecter_db()) as db:
        options_equipements = db.execute(
            "SELECT id, nom, ip FROM equipements ORDER BY nom"
        ).fetchall()

    return render_template(
        "topologie.html",
        equipements=equipements,
        liaisons=liaisons,
        options_equipements=options_equipements,
        types_liaisons=TYPES_LIAISONS,
        largeur=largeur,
        hauteur=hauteur,
    )


@app.route("/topologie/etat")
def topologie_etat():
    with closing(connecter_db()) as db:
        equipements = db.execute(
            """
            SELECT e.id, e.nom, e.statut,
                   (
                       SELECT m.latency_ms
                       FROM mesures_agents m
                       WHERE m.equipement_id = e.id
                         AND m.latency_ms IS NOT NULL
                       ORDER BY m.collecte_le DESC, m.id DESC
                       LIMIT 1
                   ) AS latency_ms
            FROM equipements e
            ORDER BY e.id
            """
        ).fetchall()
        liaisons = db.execute(
            """
            SELECT id,
                   COALESCE(parent_id, equipement_source_id) AS parent_id,
                   COALESCE(child_id, equipement_destination_id) AS child_id
            FROM equipement_liaisons
            ORDER BY id
            """
        ).fetchall()

    etats = {equipement["id"]: equipement for equipement in equipements}
    resultat_liaisons = []
    for liaison in liaisons:
        parent = etats[liaison["parent_id"]]
        enfant = etats[liaison["child_id"]]
        latences = [
            equipement["latency_ms"]
            for equipement in (parent, enfant)
            if equipement["latency_ms"] is not None
        ]
        latence = round(sum(latences) / len(latences), 2) if latences else None
        if STATUT_EN_PANNE in (parent["statut"], enfant["statut"]):
            etat_liaison = "down"
        elif latence is not None and latence >= 200:
            etat_liaison = "warning"
        else:
            etat_liaison = "up"
        resultat_liaisons.append({
            "id": liaison["id"],
            "parent_id": liaison["parent_id"],
            "child_id": liaison["child_id"],
            "status": etat_liaison,
            "latency_ms": latence,
        })

    return jsonify({
        "equipements": [
            {
                "id": equipement["id"],
                "nom": etats[equipement["id"]]["nom"],
                "statut": equipement["statut"],
                "latency_ms": equipement["latency_ms"],
            }
            for equipement in equipements
        ],
        "liaisons": resultat_liaisons,
        "seuil_latence_elevee_ms": 200,
    })


@app.route("/topologie/liaisons", methods=["POST"])
def ajouter_liaison_topologie():
    try:
        parent_id = int(request.form.get("parent_id", ""))
        child_id = int(request.form.get("child_id", ""))
    except ValueError:
        flash("Sélectionnez deux équipements valides.", "warning")
        return redirect(url_for("topologie"))

    type_liaison = request.form.get("type_liaison", "").strip()
    etiquette = request.form.get("etiquette", "").strip()
    capacite = request.form.get("capacite", "").strip()
    if parent_id == child_id or min(parent_id, child_id) < 1:
        flash("Une liaison doit relier deux équipements différents.", "warning")
        return redirect(url_for("topologie"))
    if type_liaison not in TYPES_LIAISONS:
        flash("Sélectionnez un type de liaison valide.", "warning")
        return redirect(url_for("topologie"))
    if len(etiquette) > 100 or len(capacite) > 50:
        flash("Le libellé est limité à 100 caractères et la capacité à 50.", "warning")
        return redirect(url_for("topologie"))

    source_id, destination_id = sorted((parent_id, child_id))
    with closing(connecter_db()) as db:
        existants = db.execute(
            """
            SELECT COUNT(*) FROM equipements
            WHERE id IN (?, ?)
            """,
            (source_id, destination_id),
        ).fetchone()[0]
        if existants != 2:
            flash("Un des équipements sélectionnés est introuvable.", "warning")
            return redirect(url_for("topologie"))
        cycle = db.execute(
            """
            WITH RECURSIVE descendants(id) AS (
                SELECT child_id FROM equipement_liaisons
                WHERE parent_id = ?
                UNION
                SELECT liaison.child_id
                FROM equipement_liaisons liaison
                JOIN descendants ON liaison.parent_id = descendants.id
            )
            SELECT 1 FROM descendants WHERE id = ? LIMIT 1
            """,
            (child_id, parent_id),
        ).fetchone()
        if cycle is not None:
            flash("Cette liaison créerait une boucle dans la hiérarchie.", "warning")
            return redirect(url_for("topologie"))
        try:
            with db:
                db.execute(
                    """
                    INSERT INTO equipement_liaisons (
                        equipement_source_id, equipement_destination_id,
                        type_liaison, etiquette, capacite, parent_id, child_id,
                        cree_le
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_id,
                        destination_id,
                        type_liaison,
                        etiquette,
                        capacite,
                        parent_id,
                        child_id,
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                )
        except sqlite3.IntegrityError:
            flash("Une liaison existe déjà entre ces équipements.", "warning")
            return redirect(url_for("topologie"))

    enregistrer_activite(
        "topologie",
        "Liaison réseau ajoutée",
        f"Équipement amont #{parent_id} → aval #{child_id} · {type_liaison}",
        source="interface",
    )
    flash("Liaison réseau ajoutée à la topologie.", "success")
    return redirect(url_for("topologie"))


@app.route("/topologie/liaisons/<int:liaison_id>/supprimer", methods=["POST"])
def supprimer_liaison_topologie(liaison_id):
    with closing(connecter_db()) as db:
        with db:
            resultat = db.execute(
                "DELETE FROM equipement_liaisons WHERE id = ?",
                (liaison_id,),
            )
    if resultat.rowcount:
        enregistrer_activite(
            "topologie",
            "Liaison réseau supprimée",
            f"Liaison #{liaison_id}",
            source="interface",
        )
        flash("Liaison réseau supprimée.", "success")
    else:
        flash("Liaison introuvable.", "warning")
    return redirect(url_for("topologie"))


def lire_jetons_api():
    with closing(connecter_db()) as db:
        return db.execute(
            """
            SELECT id, libelle, prefixe, cree_le, derniere_utilisation, revoque_le
            FROM api_tokens
            ORDER BY id DESC
            """
        ).fetchall()


@app.route("/integrations/api-tokens", methods=["GET", "POST"])
def gestion_jetons_api():
    token_affiche = None
    if request.method == "POST":
        libelle = request.form.get("libelle", "").strip()
        if not libelle or len(libelle) > 100:
            flash("Le libellé est obligatoire et limité à 100 caractères.", "warning")
        else:
            token_affiche = "nwt_" + secrets.token_urlsafe(32)
            empreinte = hashlib.sha256(token_affiche.encode("utf-8")).hexdigest()
            with closing(connecter_db()) as db:
                with db:
                    db.execute(
                        """
                        INSERT INTO api_tokens (
                            libelle, prefixe, empreinte, cree_par, cree_le
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            libelle,
                            token_affiche[:14],
                            empreinte,
                            session["user_id"],
                            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        ),
                    )
            flash(
                "Copiez le jeton maintenant; sa valeur complète ne sera plus affichée.",
                "success",
            )
    page = render_template(
        "api_tokens.html",
        jetons=lire_jetons_api(),
        token_affiche=token_affiche,
        url_api=url_for(
            "api_v1_equipements",
            tenant_slug=g.tenant["slug"],
            _external=False,
        ),
    )
    if token_affiche:
        response = make_response(page)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response
    return page


@app.route("/integrations/api-tokens/<int:token_id>/revoquer", methods=["POST"])
def revoquer_jeton_api(token_id):
    with closing(connecter_db()) as db:
        with db:
            resultat = db.execute(
                """
                UPDATE api_tokens SET revoque_le = ?
                WHERE id = ? AND revoque_le IS NULL
                """,
                (
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    token_id,
                ),
            )
    if resultat.rowcount:
        flash("Jeton API révoqué.", "success")
    else:
        flash("Jeton introuvable ou déjà révoqué.", "info")
    return redirect(url_for("gestion_jetons_api"))


def authentifier_jeton_api():
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return None, (jsonify({"erreur": "Jeton Bearer requis."}), 401)

    token = authorization[7:].strip()
    if len(token) < 20 or len(token) > 100:
        return None, (jsonify({"erreur": "Jeton invalide."}), 401)

    prefixe = token[:14]
    empreinte = hashlib.sha256(token.encode("utf-8")).hexdigest()
    maintenant_epoch = int(time.time())
    fenetre = maintenant_epoch // 60
    with closing(connecter_db()) as db:
        db.execute("BEGIN IMMEDIATE")
        jeton = db.execute(
            """
            SELECT id, empreinte FROM api_tokens
            WHERE prefixe = ? AND revoque_le IS NULL
            """,
            (prefixe,),
        ).fetchone()
        if jeton is None or not hmac.compare_digest(jeton["empreinte"], empreinte):
            db.rollback()
            return None, (jsonify({"erreur": "Jeton invalide ou révoqué."}), 401)

        limite = db.execute(
            """
            SELECT fenetre_debut, nombre_requetes
            FROM api_rate_limits WHERE token_id = ?
            """,
            (jeton["id"],),
        ).fetchone()
        if (
            limite is not None
            and limite["fenetre_debut"] == fenetre
            and limite["nombre_requetes"] >= LIMITE_REQUETES_API_PAR_MINUTE
        ):
            db.rollback()
            attente = 60 - (maintenant_epoch % 60)
            return None, (
                jsonify({"erreur": "Limite de requêtes dépassée."}),
                429,
                {"Retry-After": str(attente)},
            )

        nombre_requetes = (
            limite["nombre_requetes"] + 1
            if limite is not None and limite["fenetre_debut"] == fenetre
            else 1
        )
        db.execute(
            """
            INSERT INTO api_rate_limits (token_id, fenetre_debut, nombre_requetes)
            VALUES (?, ?, ?)
            ON CONFLICT (token_id) DO UPDATE SET
                fenetre_debut = excluded.fenetre_debut,
                nombre_requetes = excluded.nombre_requetes
            """,
            (jeton["id"], fenetre, nombre_requetes),
        )
        db.execute(
            "UPDATE api_tokens SET derniere_utilisation = ? WHERE id = ?",
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                jeton["id"],
            ),
        )
        db.commit()
    return jeton, None


@app.route("/api/v1/<tenant_slug>/equipements", methods=["GET"])
def api_v1_equipements(tenant_slug):
    jeton, erreur = authentifier_jeton_api()
    if erreur:
        return erreur
    with closing(connecter_db()) as db:
        equipements = db.execute(
            """
            SELECT id, nom, type, ip, vlan, statut, mode,
                   derniere_verification
            FROM equipements ORDER BY id
            """
        ).fetchall()
    return jsonify({
        "tenant": tenant_slug,
        "equipements": [dict(equipement) for equipement in equipements],
    })


@app.route("/api/v1/<tenant_slug>/mesures", methods=["POST"])
def api_v1_mesures(tenant_slug):
    jeton, erreur = authentifier_jeton_api()
    if erreur:
        return erreur
    if request.mimetype != "application/json":
        return jsonify({"erreur": "Le contenu doit être au format JSON."}), 415
    if request.content_length is not None and request.content_length > 32 * 1024:
        return jsonify({"erreur": "La requête dépasse la limite de 32 Ko."}), 413
    corps = request.get_data(cache=False, as_text=True)
    if len(corps.encode("utf-8")) > 32 * 1024:
        return jsonify({"erreur": "La requête dépasse la limite de 32 Ko."}), 413
    try:
        donnees = json.loads(corps)
    except json.JSONDecodeError:
        return jsonify({"erreur": "Le JSON est invalide."}), 400
    if not isinstance(donnees, dict):
        return jsonify({"erreur": "Un objet JSON est attendu."}), 400

    equipement_id = donnees.get("equipement_id")
    sample_id = donnees.get("sample_id")
    metriques = donnees.get("metriques")
    champs_autorises = {"equipement_id", "sample_id", "collecte_le", "metriques"}
    if (
        set(donnees) - champs_autorises
        or isinstance(equipement_id, bool)
        or not isinstance(equipement_id, int)
        or not isinstance(sample_id, str)
        or not isinstance(metriques, dict)
        or not metriques
        or set(metriques) - set(METRIQUES_AGENT)
    ):
        return jsonify({"erreur": "Les champs de mesure sont invalides."}), 400
    try:
        sample_id = str(uuid.UUID(sample_id))
    except ValueError:
        return jsonify({"erreur": "sample_id doit être un identifiant UUID."}), 400

    valeurs = {}
    for nom, valeur in metriques.items():
        minimum, maximum = METRIQUES_AGENT[nom]
        if (
            isinstance(valeur, bool)
            or not isinstance(valeur, (int, float))
            or not math.isfinite(float(valeur))
            or not minimum <= float(valeur) <= maximum
        ):
            return jsonify({"erreur": f"La métrique {nom} est invalide."}), 400
        valeurs[nom] = float(valeur)

    collecte_brute = donnees.get("collecte_le")
    if "collecte_le" in donnees and not isinstance(collecte_brute, str):
        return jsonify({"erreur": "La date doit être ISO 8601 avec fuseau horaire."}), 400
    try:
        collecte = (
            datetime.fromisoformat(collecte_brute.replace("Z", "+00:00"))
            if collecte_brute is not None
            else datetime.now(timezone.utc)
        )
        if collecte.tzinfo is None:
            raise ValueError
        collecte = collecte.astimezone(timezone.utc)
    except ValueError:
        return jsonify({"erreur": "La date doit être ISO 8601 avec fuseau horaire."}), 400

    with closing(connecter_db()) as db:
        equipement = db.execute(
            "SELECT id FROM equipements WHERE id = ?",
            (equipement_id,),
        ).fetchone()
        if equipement is None:
            return jsonify({"erreur": "Équipement introuvable dans cet espace."}), 404
        deja_recue = db.execute(
            """
            SELECT id FROM mesures_agents
            WHERE api_token_id = ? AND sample_id = ?
            """,
            (jeton["id"], sample_id),
        ).fetchone()
        if deja_recue is not None:
            return jsonify({
                "id": deja_recue["id"],
                "statut": "déjà enregistrée",
            }), 200
        with db:
            curseur = db.execute(
                """
                INSERT INTO mesures_agents (
                    equipement_id, api_token_id, sample_id, collecte_le, recue_le,
                    cpu_percent, memory_percent, disk_percent, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (api_token_id, sample_id) DO NOTHING
                """,
                (
                    equipement_id,
                    jeton["id"],
                    sample_id,
                    collecte.isoformat(timespec="seconds"),
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    valeurs.get("cpu_percent"),
                    valeurs.get("memory_percent"),
                    valeurs.get("disk_percent"),
                    valeurs.get("latency_ms"),
                ),
            )
            if curseur.rowcount:
                mesure_id = curseur.lastrowid
                statut = "enregistrée"
            else:
                deja_recue = db.execute(
                    """
                    SELECT id FROM mesures_agents
                    WHERE api_token_id = ? AND sample_id = ?
                    """,
                    (jeton["id"], sample_id),
                ).fetchone()
                mesure_id = deja_recue["id"]
                statut = "déjà enregistrée"
    code = 201 if statut == "enregistrée" else 200
    return jsonify({"id": mesure_id, "statut": statut}), code


def configuration_telegram(slug):
    suffixe = (
        "NETWATCH"
        if slug == TENANT_DEFAULT_SLUG
        else f"NETWATCH_{re.sub(r'[^A-Z0-9]+', '_', slug.upper()).strip('_')}"
    )
    return {
        "bot_token": os.environ.get(f"{suffixe}_TELEGRAM_BOT_TOKEN", ""),
        "secret": os.environ.get(f"{suffixe}_TELEGRAM_WEBHOOK_SECRET", ""),
        "chat_ids": {
            valeur.strip()
            for valeur in os.environ.get(
                f"{suffixe}_TELEGRAM_ALLOWED_CHAT_IDS",
                "",
            ).split(",")
            if valeur.strip()
        },
        "user_ids": {
            valeur.strip()
            for valeur in os.environ.get(
                f"{suffixe}_TELEGRAM_ALLOWED_USER_IDS",
                "",
            ).split(",")
            if valeur.strip()
        },
    }


def envoyer_reponse_telegram(bot_token, chat_id, texte):
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    contenu = json.dumps(
        {"chat_id": chat_id, "text": texte},
        ensure_ascii=False,
    ).encode("utf-8")
    requete = urllib.request.Request(
        url,
        data=contenu,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(requete, timeout=5) as reponse:
            resultat = json.loads(reponse.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        LOGGER.error("Échec d’envoi d’une réponse ChatOps Telegram.")
        return False
    return (
        reponse.status == 200
        and isinstance(resultat, dict)
        and resultat.get("ok") is True
    )


@app.route("/webhooks/telegram/<tenant_slug>", methods=["POST"])
def webhook_telegram(tenant_slug):
    if request.content_length is not None and request.content_length > 16 * 1024:
        return jsonify({"erreur": "Événement Telegram trop volumineux."}), 413
    if not request.is_json:
        return jsonify({"erreur": "Le contenu Telegram doit être au format JSON."}), 415
    configuration = configuration_telegram(tenant_slug)
    secret_recu = request.headers.get(
        "X-Telegram-Bot-Api-Secret-Token",
        "",
    )
    if not configuration["secret"] or not hmac.compare_digest(
        secret_recu.encode("utf-8"),
        configuration["secret"].encode("utf-8"),
    ):
        return jsonify({"erreur": "Signature Telegram invalide."}), 403
    if (
        not configuration["bot_token"]
        or not configuration["chat_ids"]
        or not configuration["user_ids"]
    ):
        return jsonify({"erreur": "ChatOps Telegram non configuré."}), 503

    try:
        corps = request.get_data(cache=False)
        if len(corps) > 16 * 1024:
            return jsonify({"erreur": "Événement Telegram trop volumineux."}), 413
        update = json.loads(corps)
    except (TypeError, ValueError):
        return jsonify({"erreur": "Événement Telegram JSON invalide."}), 400
    if not isinstance(update, dict):
        return jsonify({"erreur": "Événement Telegram JSON invalide."}), 400
    message = update.get("message")
    if not isinstance(message, dict):
        return jsonify({"ok": True})
    chat = message.get("chat")
    texte_recu = message.get("text")
    if not isinstance(chat, dict) or not isinstance(texte_recu, str):
        return jsonify({"ok": True})

    chat_id = str(chat.get("id", ""))
    if chat_id not in configuration["chat_ids"]:
        return jsonify({"erreur": "Conversation non autorisée."}), 403
    utilisateur_telegram = message.get("from")
    if (
        not isinstance(utilisateur_telegram, dict)
        or str(utilisateur_telegram.get("id", ""))
        not in configuration["user_ids"]
    ):
        return jsonify({"erreur": "Utilisateur Telegram non autorisé."}), 403
    commande = texte_recu.strip().split(maxsplit=1)[0].split("@", 1)[0].lower()

    if commande == "/statut":
        with closing(connecter_db()) as db:
            total = db.execute(
                "SELECT COUNT(*) FROM equipements"
            ).fetchone()[0]
            disponibles = db.execute(
                "SELECT COUNT(*) FROM equipements WHERE statut = 'Disponible'"
            ).fetchone()[0]
            en_panne = db.execute(
                "SELECT COUNT(*) FROM equipements WHERE statut = ?",
                (STATUT_EN_PANNE,),
            ).fetchone()[0]
            incidents_ouverts = db.execute(
                "SELECT COUNT(*) FROM incidents WHERE statut = 'Ouvert'"
            ).fetchone()[0]
        reponse = (
            f"NetWatch · {g.tenant['nom']}\n"
            f"Équipements : {total}\n"
            f"Disponibles : {disponibles}\n"
            f"En panne : {en_panne}\n"
            f"Incidents ouverts : {incidents_ouverts}"
        )
    elif commande == "/aide":
        reponse = (
            "Commandes disponibles : /statut. "
            "Les commandes qui modifient le réseau ne sont pas activées."
        )
    else:
        reponse = (
            "Commande non disponible. Utilisez /statut ou /aide; "
            "aucune action distante n’est exécutée par ChatOps."
        )

    if not envoyer_reponse_telegram(
        configuration["bot_token"],
        chat_id,
        reponse,
    ):
        return jsonify({"erreur": "Réponse Telegram indisponible."}), 502
    return jsonify({"ok": True})


def erreurs_equipement(valeurs, types, vlans):
    erreurs = []
    if not valeurs["nom"] or len(valeurs["nom"]) > 100:
        erreurs.append("Le nom est obligatoire et limité à 100 caractères.")
    if valeurs["type"] not in types:
        erreurs.append("Sélectionne un type d'équipement valide.")
    try:
        ipaddress.ip_address(valeurs["ip"])
    except ValueError:
        erreurs.append("Saisis une adresse IP valide.")
    if valeurs["vlan"] not in vlans:
        erreurs.append("Sélectionne un VLAN ou réseau valide.")
    return erreurs


def enregistrer_equipement(valeurs):
    try:
        with connecter_db() as db:
            doublon = db.execute(
                "SELECT 1 FROM equipements WHERE nom = ? COLLATE NOCASE",
                (valeurs["nom"],)
            ).fetchone()
            if doublon:
                return False

            db.execute("""
                INSERT INTO equipements
                (nom, type, ip, vlan, statut, mode)
                VALUES (?, ?, ?, ?, 'Disponible', 'DEMO')
            """, (
                valeurs["nom"],
                valeurs["type"],
                valeurs["ip"],
                valeurs["vlan"]
            ))
    except sqlite3.IntegrityError:
        return False
    return True


def mettre_a_jour_equipement(equipement_id, ancien_nom, valeurs):
    try:
        with connecter_db() as db:
            db.execute("BEGIN IMMEDIATE")
            doublon = db.execute("""
                SELECT 1 FROM equipements
                WHERE nom = ? COLLATE NOCASE AND id != ?
            """, (valeurs["nom"], equipement_id)).fetchone()
            if doublon:
                return False

            db.execute("""
                UPDATE equipements
                SET nom = ?, type = ?, ip = ?, vlan = ?
                WHERE id = ?
            """, (
                valeurs["nom"],
                valeurs["type"],
                valeurs["ip"],
                valeurs["vlan"],
                equipement_id
            ))

            if ancien_nom != valeurs["nom"]:
                db.execute(
                    "UPDATE incidents SET equipement = ? WHERE equipement = ?",
                    (valeurs["nom"], ancien_nom)
                )
    except sqlite3.IntegrityError:
        return False
    return True


def supprimer_equipement_db(equipement_id):
    with connecter_db() as db:
        db.execute("BEGIN IMMEDIATE")
        equipement = db.execute(
            "SELECT nom FROM equipements WHERE id = ?",
            (equipement_id,)
        ).fetchone()
        if equipement is None:
            return "missing"

        nombre_incidents = db.execute(
            "SELECT COUNT(*) FROM incidents WHERE equipement = ?",
            (equipement["nom"],)
        ).fetchone()[0]
        if nombre_incidents:
            return "has_incidents"

        db.execute("DELETE FROM equipements WHERE id = ?", (equipement_id,))
    return "deleted"


@app.route("/equipements/ajouter", methods=["GET", "POST"])
def ajouter_equipement():
    valeurs = {"nom": "", "type": "", "ip": "", "vlan": ""}

    if request.method == "POST":
        valeurs = {
            champ: request.form.get(champ, "").strip()
            for champ in valeurs
        }
        erreurs = erreurs_equipement(valeurs, TYPES_EQUIPEMENTS, VLANS_AUTORISES)
        for erreur in erreurs:
            flash(erreur, "warning")

        if not erreurs:
            if enregistrer_equipement(valeurs):
                flash("Équipement ajouté à l'inventaire.", "success")
                return redirect(url_for("liste_equipements"))
            flash("Un équipement porte déjà ce nom.", "warning")

    return render_template(
        "ajouter_equipement.html",
        valeurs=valeurs,
        types=TYPES_EQUIPEMENTS,
        vlans=VLANS_AUTORISES
    )


@app.route("/equipements/modifier/<int:equipement_id>", methods=["GET", "POST"])
def modifier_equipement(equipement_id):
    with connecter_db() as db:
        equipement = db.execute(
            """SELECT id, nom, type, ip, vlan, statut, mode,
                      derniere_verification
               FROM equipements WHERE id = ?""",
            (equipement_id,)
        ).fetchone()

    if equipement is None:
        flash(MESSAGE_EQUIPEMENT_ABSENT, "warning")
        return redirect(url_for("liste_equipements"))

    valeurs = {
        champ: equipement[champ]
        for champ in ("nom", "type", "ip", "vlan")
    }

    if request.method == "POST":
        valeurs = {
            champ: request.form.get(champ, "").strip()
            for champ in valeurs
        }
        erreurs = erreurs_equipement(
            valeurs,
            TYPES_EQUIPEMENTS,
            VLANS_AUTORISES
        )
        for erreur in erreurs:
            flash(erreur, "warning")

        if not erreurs:
            if mettre_a_jour_equipement(
                equipement_id,
                equipement["nom"],
                valeurs
            ):
                flash("Équipement modifié. Son état et son historique sont conservés.", "success")
                return redirect(url_for("liste_equipements"))
            flash("Un autre équipement porte déjà ce nom.", "warning")

    return render_template(
        "modifier_equipement.html",
        equipement=equipement,
        valeurs=valeurs,
        types=TYPES_EQUIPEMENTS,
        vlans=VLANS_AUTORISES
    )


@app.route("/equipements/supprimer/<int:equipement_id>", methods=["POST"])
def supprimer_equipement(equipement_id):
    resultat = supprimer_equipement_db(equipement_id)
    if resultat == "missing":
        flash(MESSAGE_EQUIPEMENT_ABSENT, "warning")
    elif resultat == "has_incidents":
        flash(
            "Suppression refusée : cet équipement possède un historique "
            "d'incidents. Les données ont été conservées.",
            "warning"
        )
    else:
        flash("Équipement supprimé avec succès.", "success")
    return redirect(url_for("liste_equipements"))


@app.route("/equipements/<int:equipement_id>")
def detail_equipement(equipement_id):
    with connecter_db() as db:
        equipement = db.execute(
            """SELECT id, nom, type, ip, vlan, statut, mode,
                      derniere_verification
               FROM equipements WHERE id = ?""",
            (equipement_id,)
        ).fetchone()

        if equipement is not None:
            incidents = db.execute("""
                SELECT * FROM incidents
                WHERE equipement = ?
                ORDER BY id DESC
            """, (equipement["nom"],)).fetchall()

    if equipement is None:
        flash("Aucun équipement ne correspond à cet identifiant.", "warning")
        return redirect(url_for("accueil"))

    total_incidents = len(incidents)
    incidents_ouverts = sum(
        1 for incident in incidents
        if incident["statut"] == "Ouvert"
    )

    return render_template(
        "detail_equipement.html",
        equipement=equipement,
        incidents=incidents,
        total_incidents=total_incidents,
        incidents_ouverts=incidents_ouverts
    )


if __name__ == "__main__":
    initialiser_db()
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
