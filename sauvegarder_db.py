import sqlite3
from contextlib import closing
from datetime import datetime

import app as app_module


def sauvegarder():
    app_module.initialiser_catalogue()
    with closing(app_module.connecter_catalogue()) as catalogue:
        entreprises = catalogue.execute(
            "SELECT * FROM entreprises ORDER BY id"
        ).fetchall()

    date = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    for entreprise in entreprises:
        base = app_module.chemin_db_tenant(entreprise)
        if not base.is_file():
            print(
                f"Erreur : base de données introuvable pour "
                f"{entreprise['nom']} ({base})."
            )
            continue

        dossier_sauvegarde = app_module.BASE_DIR / "sauvegardes"
        if entreprise["slug"] != app_module.TENANT_DEFAULT_SLUG:
            dossier_sauvegarde /= entreprise["slug"]
        dossier_sauvegarde.mkdir(parents=True, exist_ok=True)
        prefixe = (
            "supervision"
            if entreprise["slug"] == app_module.TENANT_DEFAULT_SLUG
            else f"supervision_{entreprise['slug']}"
        )
        destination = dossier_sauvegarde / f"{prefixe}_{date}.db"

        try:
            with closing(sqlite3.connect(base)) as source:
                with closing(sqlite3.connect(destination)) as copie:
                    source.backup(copie)
            print(
                f"Sauvegarde réussie pour {entreprise['nom']} : {destination}"
            )
        except sqlite3.Error as erreur:
            print(
                f"Erreur de sauvegarde pour {entreprise['nom']} : {erreur}"
            )


if __name__ == "__main__":
    sauvegarder()
