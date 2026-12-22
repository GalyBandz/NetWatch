import ipaddress
import json
import logging
import math
import os
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import psutil


LOGGER = logging.getLogger("netwatch.edge")
TAILLE_MAX_ECHANTILLON = 32 * 1024
DELAI_REQUETE_SECONDES = 10
LIMITES_METRIQUES = {
    "cpu_percent": (0.0, 100.0),
    "memory_percent": (0.0, 100.0),
    "disk_percent": (0.0, 100.0),
    "latency_ms": (0.0, 86_400_000.0),
}


class RefuserRedirections(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def ouvrir_requete(requete, timeout):
    ouvreur = urllib.request.build_opener(RefuserRedirections())
    return ouvreur.open(requete, timeout=timeout)


def valider_url_api(url):
    if not isinstance(url, str):
        raise ValueError("URL API mal formée.")
    try:
        adresse = urllib.parse.urlsplit(url)
        adresse.port
    except ValueError as erreur:
        raise ValueError("URL API mal formée.") from erreur

    segments = adresse.path.split("/")
    if (
        adresse.scheme not in {"https", "http"}
        or not adresse.hostname
        or adresse.username
        or adresse.password
        or adresse.query
        or adresse.fragment
        or len(segments) != 5
        or segments[1:3] != ["api", "v1"]
        or not segments[3]
        or segments[4] != "mesures"
    ):
        raise ValueError(
            "L’URL doit cibler /api/v1/<entreprise>/mesures sans identifiants ni paramètres."
        )

    if adresse.scheme == "http":
        hote = adresse.hostname.lower()
        try:
            local = ipaddress.ip_address(hote).is_loopback
        except ValueError:
            local = hote == "localhost" or hote.endswith(".localhost")
        if not local:
            raise ValueError("HTTP en clair est autorisé uniquement sur la machine locale.")
    return url


def collecter_metriques():
    racine = Path.cwd().anchor or os.path.abspath(os.sep)
    return {
        "cpu_percent": float(psutil.cpu_percent(interval=None)),
        "memory_percent": float(psutil.virtual_memory().percent),
        "disk_percent": float(psutil.disk_usage(racine).percent),
    }


class AgentEdge:
    def __init__(
        self,
        url_api,
        jeton,
        equipement_id,
        chemin_tampon,
        intervalle=60,
    ):
        self.url_api = valider_url_api(url_api)
        if not isinstance(jeton, str) or not jeton.startswith("nwt_") or len(jeton) > 100:
            raise ValueError("Le jeton Edge est invalide.")
        if isinstance(equipement_id, bool) or not isinstance(equipement_id, int):
            raise ValueError("L’identifiant équipement doit être un entier.")
        if equipement_id < 1:
            raise ValueError("L’identifiant équipement doit être positif.")
        if isinstance(intervalle, bool) or not isinstance(intervalle, int):
            raise ValueError("L’intervalle doit être un entier.")
        if not 1 <= intervalle <= 3600:
            raise ValueError("L’intervalle doit être compris entre 1 et 3600 secondes.")

        self.jeton = jeton
        self.equipement_id = equipement_id
        self.chemin_tampon = Path(chemin_tampon).expanduser()
        self.chemin_tampon.parent.mkdir(parents=True, exist_ok=True)
        self.intervalle = intervalle
        self._initialiser_tampon()

    def _connecter_tampon(self):
        return sqlite3.connect(self.chemin_tampon, timeout=30)

    def _initialiser_tampon(self):
        with closing(self._connecter_tampon()) as db:
            with db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS echantillons (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        sample_id TEXT NOT NULL UNIQUE,
                        payload TEXT NOT NULL,
                        tentatives INTEGER NOT NULL DEFAULT 0,
                        derniere_erreur TEXT,
                        cree_le TEXT NOT NULL
                    )
                """)

    def ajouter_echantillon(self, metriques, collecte_le=None):
        collecte = (
            datetime.now(timezone.utc)
            if collecte_le is None
            else collecte_le
        )
        if (
            not isinstance(collecte, datetime)
            or collecte.tzinfo is None
            or collecte.utcoffset() is None
        ):
            raise ValueError("La date de collecte doit inclure son fuseau horaire.")
        if not isinstance(metriques, dict) or not metriques:
            raise ValueError("Fournissez au moins une métrique.")
        if set(metriques) - set(LIMITES_METRIQUES):
            raise ValueError("Une ou plusieurs métriques ne sont pas prises en charge.")
        valeurs = {}
        for nom, valeur in metriques.items():
            minimum, maximum = LIMITES_METRIQUES[nom]
            if (
                isinstance(valeur, bool)
                or not isinstance(valeur, (int, float))
                or not math.isfinite(float(valeur))
                or not minimum <= float(valeur) <= maximum
            ):
                raise ValueError(f"La métrique {nom} est invalide.")
            valeurs[nom] = float(valeur)
        donnees = {
            "sample_id": str(uuid.uuid4()),
            "equipement_id": self.equipement_id,
            "collecte_le": collecte.astimezone(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "metriques": valeurs,
        }
        payload = json.dumps(donnees, allow_nan=False, separators=(",", ":"))
        if len(payload.encode("utf-8")) > TAILLE_MAX_ECHANTILLON:
            raise ValueError("L’échantillon dépasse la limite de 32 Ko.")

        with closing(self._connecter_tampon()) as db:
            with db:
                db.execute(
                    """
                    INSERT INTO echantillons (sample_id, payload, cree_le)
                    VALUES (?, ?, ?)
                    """,
                    (
                        donnees["sample_id"],
                        payload,
                        datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    ),
                )
        return donnees["sample_id"]

    def nombre_en_attente(self):
        with closing(self._connecter_tampon()) as db:
            return db.execute(
                "SELECT COUNT(*) FROM echantillons"
            ).fetchone()[0]

    def _noter_echec(self, echantillon_id, raison):
        with closing(self._connecter_tampon()) as db:
            with db:
                db.execute(
                    """
                    UPDATE echantillons
                    SET tentatives = tentatives + 1, derniere_erreur = ?
                    WHERE id = ?
                    """,
                    (raison[:200], echantillon_id),
                )

    def envoyer_en_attente(self):
        envoyes = 0
        while True:
            with closing(self._connecter_tampon()) as db:
                echantillon = db.execute(
                    """
                    SELECT id, payload FROM echantillons
                    ORDER BY id LIMIT 1
                    """
                ).fetchone()
            if echantillon is None:
                return envoyes

            requete = urllib.request.Request(
                self.url_api,
                data=echantillon[1].encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.jeton}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            try:
                with ouvrir_requete(
                    requete,
                    timeout=DELAI_REQUETE_SECONDES,
                ) as reponse:
                    code = reponse.getcode()
                    reponse.read()
            except urllib.error.HTTPError as erreur:
                self._noter_echec(echantillon[0], f"HTTP {erreur.code}")
                LOGGER.error(
                    "L’API Edge répond HTTP %s; l’échantillon reste en attente.",
                    erreur.code,
                )
                return envoyes
            except (urllib.error.URLError, TimeoutError, OSError) as erreur:
                self._noter_echec(
                    echantillon[0],
                    str(getattr(erreur, "reason", erreur)),
                )
                LOGGER.warning("API Edge indisponible; échantillon conservé localement.")
                return envoyes

            if code not in {200, 201}:
                self._noter_echec(echantillon[0], f"HTTP {code}")
                LOGGER.error(
                    "Réponse API Edge inattendue (%s); échantillon conservé.",
                    code,
                )
                return envoyes

            with closing(self._connecter_tampon()) as db:
                with db:
                    db.execute(
                        "DELETE FROM echantillons WHERE id = ?",
                        (echantillon[0],),
                    )
            envoyes += 1

    def executer(self):
        psutil.cpu_percent(interval=None)
        while True:
            self.ajouter_echantillon(collecter_metriques())
            envoyes = self.envoyer_en_attente()
            LOGGER.info(
                "Échantillons envoyés : %s; en attente locale : %s.",
                envoyes,
                self.nombre_en_attente(),
            )
            time.sleep(self.intervalle)


def main():
    url_api = os.environ.get("NETWATCH_EDGE_API_URL", "")
    jeton = os.environ.get("NETWATCH_EDGE_TOKEN", "")
    equipement_brut = os.environ.get("NETWATCH_EDGE_EQUIPMENT_ID", "")
    chemin_tampon = os.environ.get(
        "NETWATCH_EDGE_BUFFER_DB",
        str(Path.home() / ".netwatch" / "edge-buffer.sqlite3"),
    )
    intervalle_brut = os.environ.get("NETWATCH_EDGE_INTERVAL_SECONDS", "60")

    try:
        equipement_id = int(equipement_brut)
        intervalle = int(intervalle_brut)
        agent = AgentEdge(
            url_api,
            jeton,
            equipement_id,
            chemin_tampon,
            intervalle,
        )
    except ValueError as erreur:
        raise SystemExit(f"Configuration Edge invalide : {erreur}") from erreur

    LOGGER.info(
        "Agent Edge démarré pour l’équipement %s; tampon local : %s.",
        equipement_id,
        agent.chemin_tampon,
    )
    try:
        agent.executer()
    except KeyboardInterrupt:
        LOGGER.info("Arrêt demandé; les échantillons en attente sont conservés.")


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    main()
