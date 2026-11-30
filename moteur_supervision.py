import platform
import sqlite3
import subprocess
import time
from datetime import datetime
from pathlib import Path

import app as app_module

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "supervision.db"
INTERVALLE = 60


def connecter_db():
    connexion = sqlite3.connect(DB_PATH)
    connexion.row_factory = sqlite3.Row
    connexion.execute("PRAGMA foreign_keys = ON")
    return connexion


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


def cycle_verification():
    app_module.initialiser_db()
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    print("\n===== CYCLE NETWATCH =====")
    print(maintenant)

    with connecter_db() as db:
        equipements = db.execute(
            "SELECT * FROM equipements WHERE mode = 'REAL' ORDER BY id"
        ).fetchall()

    if not equipements:
        print("Aucun équipement en mode REAL. Le moteur attend le prochain cycle.")
        print("===== FIN DU CYCLE =====")
        return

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

    print("===== FIN DU CYCLE =====")


def main():
    app_module.initialiser_db()
    print("Moteur NetWatch démarré.")
    print(f"Intervalle : {INTERVALLE} secondes")

    while True:
        cycle_verification()
        time.sleep(INTERVALLE)


if __name__ == "__main__":
    main()
