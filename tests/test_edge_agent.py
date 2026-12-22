import json
import sqlite3
import tempfile
import unittest
import urllib.error
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from edge_agent import AgentEdge, collecter_metriques


class EdgeAgentTests(unittest.TestCase):
    def test_plain_http_is_allowed_only_for_loopback_hosts(self):
        with tempfile.TemporaryDirectory() as dossier:
            agent = AgentEdge(
                "http://127.0.0.1:5000/api/v1/netwatch/mesures",
                "nwt_test-token",
                1,
                Path(dossier) / "allowed.sqlite3",
            )
            self.assertEqual(agent.equipement_id, 1)
            with self.assertRaises(ValueError):
                AgentEdge(
                    "http://example.com/api/v1/netwatch/mesures",
                    "nwt_test-token",
                    1,
                    Path(dossier) / "invalid.sqlite3",
                )
            with self.assertRaises(ValueError):
                AgentEdge(
                    "https://user:password@example.com/api/v1/netwatch/mesures",
                    "nwt_test-token",
                    1,
                    Path(dossier) / "credentials.sqlite3",
                )

    def test_offline_samples_persist_and_replay_with_a_stable_id(self):
        with tempfile.TemporaryDirectory() as dossier:
            chemin_tampon = Path(dossier) / "tampon.sqlite3"
            agent = AgentEdge(
                "https://netwatch.example.com/api/v1/client-test/mesures",
                "nwt_secret-for-test",
                42,
                chemin_tampon,
                intervalle=15,
            )
            with self.assertRaises(ValueError):
                agent.ajouter_echantillon({"cpu_percent": 101})
            with self.assertRaises(ValueError):
                agent.ajouter_echantillon(
                    {"cpu_percent": 20},
                    datetime(2026, 1, 1),
                )
            sample_id = agent.ajouter_echantillon(
                {"cpu_percent": 23.5, "memory_percent": 70.0},
                datetime(2026, 1, 1, tzinfo=timezone.utc),
            )
            agent_apres_redemarrage = AgentEdge(
                "https://netwatch.example.com/api/v1/client-test/mesures",
                "nwt_secret-for-test",
                42,
                chemin_tampon,
            )
            self.assertEqual(agent_apres_redemarrage.nombre_en_attente(), 1)

            with patch(
                "edge_agent.ouvrir_requete",
                side_effect=urllib.error.URLError("offline"),
            ):
                self.assertEqual(agent_apres_redemarrage.envoyer_en_attente(), 0)
            self.assertEqual(agent_apres_redemarrage.nombre_en_attente(), 1)

            class Reponse:
                def __enter__(self):
                    return self

                def __exit__(self, *_):
                    return False

                def getcode(self):
                    return 201

                def read(self):
                    return b""

            with patch("edge_agent.ouvrir_requete", return_value=Reponse()) as ouvrir:
                self.assertEqual(agent_apres_redemarrage.envoyer_en_attente(), 1)
            self.assertEqual(agent_apres_redemarrage.nombre_en_attente(), 0)
            requete = ouvrir.call_args.args[0]
            contenu = json.loads(requete.data)
            self.assertEqual(contenu["sample_id"], sample_id)
            self.assertEqual(contenu["equipement_id"], 42)
            self.assertEqual(requete.get_header("Authorization"), "Bearer nwt_secret-for-test")

            with closing(sqlite3.connect(chemin_tampon)) as db:
                lignes = db.execute("SELECT payload FROM echantillons").fetchall()
            self.assertEqual(lignes, [])

    def test_agent_collects_only_supported_host_metrics(self):
        mesures = collecter_metriques()
        self.assertEqual(
            set(mesures),
            {"cpu_percent", "memory_percent", "disk_percent"},
        )
        for valeur in mesures.values():
            self.assertGreaterEqual(valeur, 0)
            self.assertLessEqual(valeur, 100)


if __name__ == "__main__":
    unittest.main()
