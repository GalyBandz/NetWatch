import logging
import platform
import smtplib
import subprocess
import time
from contextlib import closing
from datetime import datetime, timedelta

import app as app_module
from alertes_externes import ConfigurationAlerteInvalide, envoyer_alerte
from sondes_hybrides import sonder_service

INTERVALLE = 60
LOGGER = logging.getLogger("netwatch.alertes")


def connecter_db():
    return app_module.connecter_db()


def verifier_ip(ip):
    if not ip:
        return False

    parametre = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        resultat = subprocess.run(
            ["ping", parametre, "1", ip],
            capture_output=True,
            text=True,
            timeout=4,
        )
        return resultat.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def enregistrer_verification(equipement, resultat, mode, detail=""):
    date_verification = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with connecter_db() as db:
        db.execute(
            """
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
            """,
            (
                equipement["id"],
                equipement["nom"],
                equipement["ip"],
                resultat,
                mode,
                detail,
                date_verification,
            ),
        )
        db.execute(
            "UPDATE equipements SET derniere_verification = ? WHERE id = ?",
            (date_verification, equipement["id"]),
        )


def appliquer_etat_reel(equipement, est_accessible):
    nouvel_etat = "Disponible" if est_accessible else "En panne"
    if equipement["statut"] == nouvel_etat:
        return

    detail = (
        "Rétablissement détecté par le moteur de supervision."
        if est_accessible
        else "Aucune réponse du ping détectée par le moteur de supervision."
    )
    app_module.traiter_changement_etat(
        equipement["id"],
        nouvel_etat,
        detail,
    )


def cycle_verification(charger_donnees_demo=None):
    if charger_donnees_demo is None:
        charger_donnees_demo = (
            app_module.slug_tenant_actuel()
            == app_module.TENANT_DEFAULT_SLUG
        )
    app_module.initialiser_db(
        charger_donnees_demo=charger_donnees_demo,
    )
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    print("\n===== CYCLE NETWATCH =====")
    print(maintenant)

    with connecter_db() as db:
        equipements = db.execute(
            "SELECT * FROM equipements WHERE mode = 'REAL' ORDER BY id"
        ).fetchall()

    if not equipements:
        print("Aucun équipement en mode REAL. Le moteur attend le prochain cycle.")
    else:
        for equipement in equipements:
            est_accessible = verifier_ip(equipement["ip"])
            resultat = "Disponible" if est_accessible else "Indisponible"
            detail = (
                "Réponse du ping reçue depuis la machine locale."
                if est_accessible
                else "Aucune réponse du ping depuis la machine locale."
            )

            enregistrer_verification(equipement, resultat, "REAL", detail)
            appliquer_etat_reel(equipement, est_accessible)
            print(
                f"- {equipement['nom']} ({equipement['ip']}) -> {resultat}"
            )

    cycle_sondes_hybrides()

    print("===== FIN DU CYCLE =====")


def cycle_sondes_hybrides():
    with closing(connecter_db()) as db:
        services = db.execute(
            "SELECT id, nom, type_sonde, cible FROM services_surveillance ORDER BY id"
        ).fetchall()

    for service in services:
        statut, detail = sonder_service(service["type_sonde"], service["cible"])
        app_module.traiter_resultat_sonde(service, statut, detail)
        print(
            f"- Sonde {service['nom']} ({service['type_sonde']}) "
            f"-> {statut} : {detail}"
        )


def traiter_file_alertes():
    maintenant = datetime.now()
    maintenant_sql = maintenant.strftime("%Y-%m-%d %H:%M:%S")
    with closing(app_module.connecter_db()) as db:
        alertes = db.execute(
            """
            SELECT id, canal, destinataire, titre, message, tentatives
            FROM alertes_externes
            WHERE statut = 'pending'
              AND prochaine_tentative <= ?
            ORDER BY id
            LIMIT 20
            """,
            (maintenant_sql,),
        ).fetchall()

    for alerte in alertes:
        try:
            envoyer_alerte(
                alerte["canal"],
                alerte["destinataire"],
                alerte["titre"],
                alerte["message"],
            )
        except (
            ConfigurationAlerteInvalide,
            OSError,
            RuntimeError,
            smtplib.SMTPException,
            ValueError,
        ) as erreur:
            tentatives = alerte["tentatives"] + 1
            statut = "failed" if tentatives >= 5 else "pending"
            delai = min(60 * (2 ** (tentatives - 1)), 3600)
            prochaine_tentative = (
                maintenant + timedelta(seconds=delai)
            ).strftime("%Y-%m-%d %H:%M:%S")
            with closing(app_module.connecter_db()) as db:
                with db:
                    db.execute(
                        """
                        UPDATE alertes_externes
                        SET statut = ?, tentatives = ?, prochaine_tentative = ?,
                            dernier_erreur = ?
                        WHERE id = ?
                        """,
                        (
                            statut,
                            tentatives,
                            prochaine_tentative,
                            str(erreur)[:1000],
                            alerte["id"],
                        ),
                    )
            LOGGER.error(
                "Échec de l’alerte externe id=%s canal=%s tentative=%s/%s : %s",
                alerte["id"],
                alerte["canal"],
                tentatives,
                5,
                erreur,
            )
        else:
            with closing(app_module.connecter_db()) as db:
                with db:
                    db.execute(
                        """
                        UPDATE alertes_externes
                        SET statut = 'sent', tentatives = tentatives + 1,
                            dernier_erreur = NULL, envoye_le = ?
                        WHERE id = ?
                        """,
                        (
                            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            alerte["id"],
                        ),
                    )


def cycle_tous_tenants():
    app_module.initialiser_catalogue()
    for tenant in app_module.tenants_actifs():
        with app_module.contexte_base_tenant(
            app_module.chemin_db_tenant(tenant),
            tenant["slug"],
        ):
            print(f"\n===== ENTREPRISE : {tenant['nom']} ({tenant['slug']}) =====")
            cycle_verification(
                charger_donnees_demo=(
                    tenant["slug"] == app_module.TENANT_DEFAULT_SLUG
                )
            )
            traiter_file_alertes()


def main():
    app_module.initialiser_catalogue()
    print("Moteur NetWatch démarré.")
    print(f"Intervalle par entreprise : {INTERVALLE} secondes")

    while True:
        cycle_tous_tenants()
        time.sleep(INTERVALLE)


if __name__ == "__main__":
    main()
