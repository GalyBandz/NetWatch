import sqlite3
from pathlib import Path
from datetime import datetime

DOSSIER = Path(__file__).resolve().parent
BASE = DOSSIER / "supervision.db"
DOSSIER_SAUVEGARDE = DOSSIER / "sauvegardes"


def sauvegarder():
    if not BASE.exists():
        print("Erreur : base de données introuvable.")
        return

    DOSSIER_SAUVEGARDE.mkdir(exist_ok=True)
    date = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    destination = DOSSIER_SAUVEGARDE / f"supervision_{date}.db"

    try:
        with sqlite3.connect(BASE) as source:
            with sqlite3.connect(destination) as copie:
                source.backup(copie)

        print("Sauvegarde réussie !")
        print(f"Fichier : {destination}")
    except sqlite3.Error as erreur:
        print(f"Erreur de sauvegarde : {erreur}")


if __name__ == "__main__":
    sauvegarder()
