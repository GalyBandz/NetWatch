import gc
import os
import tempfile
import unittest
from contextlib import closing
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import app as app_module
import moteur_supervision
from alertes_externes import destinataires_configures
from netwatch_services import decouvrir_hotes, valider_plage_privee
from reporting import calculer_indicateurs
from sondes_hybrides import sonder_service, valider_sonde


class NetworkDiscoveryTests(unittest.TestCase):
    def test_only_small_rfc1918_ipv4_ranges_are_accepted(self):
        self.assertEqual(str(valider_plage_privee("192.168.10.0/24")), "192.168.10.0/24")
        for plage in ("8.8.8.0/24", "192.168.0.0/23", "2001:db8::/64"):
            with self.subTest(plage=plage):
                with self.assertRaises(ValueError):
                    valider_plage_privee(plage)

    def test_discovery_returns_only_addresses_that_respond(self):
        found = decouvrir_hotes(
            "192.168.10.0/30",
            sonde=lambda adresse: str(adresse).endswith(".2"),
        )
        self.assertEqual(found, ["192.168.10.2"])


class ReportingTests(unittest.TestCase):
    def test_availability_and_recovery_metrics_use_real_checks_and_period_overlap(self):
        start = datetime(2026, 1, 1, 0, 0, 0)
        end = datetime(2026, 1, 2, 0, 0, 0)
        events = [
            {
                "equipement_nom": "Routeur",
                "type_evenement": "Panne",
                "description": "Panne détectée",
                "date_evenement": "31/12/2025 23:30:00",
            },
            {
                "equipement_nom": "Routeur",
                "type_evenement": "Rétablissement",
                "description": "Rétabli",
                "date_evenement": "2026-01-01 00:30:00",
            },
        ]
        verifications = [
            {"mode": "REAL", "resultat": "Disponible", "date_verification": "2026-01-01 01:00:00"},
            {"mode": "REAL", "resultat": "Indisponible", "date_verification": "2026-01-01 02:00:00"},
            {"mode": "REAL", "resultat": "Vérification impossible", "date_verification": "2026-01-01 03:00:00"},
            {"mode": "DEMO", "resultat": "Disponible", "date_verification": "2026-01-01 03:00:00"},
        ]

        result = calculer_indicateurs(events, verifications, start, end)

        self.assertEqual(result["disponibilite"], 50.0)
        self.assertEqual(result["controles_reels"], 2)
        self.assertEqual(result["total_pannes"], 0)
        self.assertEqual(result["total_retablissements"], 1)
        self.assertEqual(result["temps_retablissement_moyen"], 60.0)
        self.assertEqual(result["indisponibilite_minutes"], 30.0)

    def test_availability_is_undefined_without_real_checks(self):
        result = calculer_indicateurs([], [], datetime(2026, 1, 1), datetime(2026, 1, 2))
        self.assertIsNone(result["disponibilite"])


class HybridProbeTests(unittest.TestCase):
    def test_vpn_probe_requires_an_rfc1918_host(self):
        self.assertEqual(valider_sonde("VPN", "192.168.10.1"), "192.168.10.1")
        with self.assertRaises(ValueError):
            valider_sonde("VPN", "8.8.8.8")

    def test_dns_probe_reports_resolved_addresses(self):
        resultat_dns = [
            (2, 1, 6, "", ("203.0.113.8", 0)),
            (2, 1, 6, "", ("203.0.113.9", 0)),
        ]
        with patch("sondes_hybrides.socket.getaddrinfo", return_value=resultat_dns):
            statut, detail = sonder_service("DNS", "cloud.example.com")
        self.assertEqual(statut, "Disponible")
        self.assertIn("203.0.113.8", detail)


class ExternalAlertTests(unittest.TestCase):
    def test_configured_destinations_are_loaded_without_provider_secrets(self):
        with patch.dict(
            os.environ,
            {
                "NETWATCH_ALERT_EMAIL_TO": "ops@example.com, noc@example.com",
                "NETWATCH_ALERT_SMS_TO": "+22370000000",
                "NETWATCH_ALERT_WHATSAPP_TO": "",
            },
            clear=True,
        ):
            self.assertEqual(
                destinataires_configures(),
                [
                    ("email", "ops@example.com"),
                    ("email", "noc@example.com"),
                    ("sms", "+22370000000"),
                ],
            )

    def test_state_changes_commit_and_are_queued_for_the_engine(self):
        ancien_chemin = app_module.DB_PATH
        ancien_etat_initialisation = app_module.INITIALISATION_DB_EN_COURS
        fichier_temporaire = tempfile.NamedTemporaryFile(
            suffix=".db",
            delete=False,
        )
        chemin_temporaire = Path(fichier_temporaire.name)
        fichier_temporaire.close()
        try:
            app_module.DB_PATH = chemin_temporaire
            app_module.INITIALISATION_DB_EN_COURS = False
            with patch.dict(os.environ, {
                "NETWATCH_ADMIN_USERNAME": "testadmin",
                "NETWATCH_ADMIN_PASSWORD": "TestAdmin123!Secure",
                "NETWATCH_ALERT_EMAIL_TO": "ops@example.com",
            }, clear=False):
                app_module.initialiser_db()
                with closing(app_module.connecter_db()) as db:
                    equipement_id = db.execute(
                        "SELECT id FROM equipements ORDER BY id LIMIT 1"
                    ).fetchone()["id"]

                app_module.traiter_changement_etat(
                    equipement_id,
                    "En panne",
                    "Panne de test",
                )
                app_module.traiter_changement_etat(
                    equipement_id,
                    "Disponible",
                    "Rétablissement de test",
                )

                with closing(app_module.connecter_db()) as db:
                    etat = db.execute(
                        "SELECT statut FROM equipements WHERE id = ?",
                        (equipement_id,),
                    ).fetchone()["statut"]
                    alertes = db.execute(
                        "SELECT canal, statut FROM alertes_externes ORDER BY id"
                    ).fetchall()
                    journal = db.execute(
                        "SELECT COUNT(*) FROM journal_activites "
                        "WHERE type_evenement = 'supervision'"
                    ).fetchone()[0]

                self.assertEqual(etat, "Disponible")
                self.assertEqual([(a["canal"], a["statut"]) for a in alertes], [
                    ("email", "pending"),
                    ("email", "pending"),
                ])
                self.assertEqual(journal, 2)

                with app_module.connecter_db() as db:
                    db.execute(
                        "UPDATE utilisateurs SET must_change_password = 0"
                    )
                client = app_module.app.test_client()
                with client.session_transaction() as session:
                    session["user_id"] = 1
                    session["csrf_token"] = "test-csrf-token"
                self.assertEqual(client.get("/rapports").status_code, 200)
                self.assertEqual(
                    client.get("/rapports/pdf").mimetype,
                    "application/pdf",
                )
                self.assertIn(
                    "equipement_nom",
                    client.get("/rapports/csv").get_data(as_text=True),
                )
                self.assertEqual(
                    client.get("/equipements/decouverte").status_code,
                    200,
                )
                self.assertEqual(client.get("/surveillances").status_code, 200)
                self.assertEqual(
                    client.post(
                        "/surveillances",
                        data={
                            "csrf_token": "test-csrf-token",
                            "nom": "Cloud de test",
                            "type_sonde": "TLS",
                            "cible": "cloud.example.com",
                        },
                    ).status_code,
                    302,
                )
                with closing(app_module.connecter_db()) as db:
                    service = db.execute(
                        "SELECT id, nom FROM services_surveillance"
                    ).fetchone()
                with patch.object(
                    moteur_supervision,
                    "sonder_service",
                    side_effect=[
                        ("En panne", "Échec de test"),
                        ("Disponible", "Rétablissement de test"),
                    ],
                ):
                    moteur_supervision.cycle_sondes_hybrides()
                    moteur_supervision.cycle_sondes_hybrides()

                with patch.object(moteur_supervision, "envoyer_alerte") as envoyer:
                    moteur_supervision.traiter_file_alertes()
                self.assertEqual(envoyer.call_count, 4)
                with closing(app_module.connecter_db()) as db:
                    statuts = [
                        ligne["statut"]
                        for ligne in db.execute(
                            "SELECT statut FROM alertes_externes ORDER BY id"
                        ).fetchall()
                    ]
                self.assertEqual(statuts, ["sent", "sent", "sent", "sent"])
        finally:
            app_module.DB_PATH = ancien_chemin
            app_module.INITIALISATION_DB_EN_COURS = ancien_etat_initialisation
            gc.collect()
            chemin_temporaire.unlink(missing_ok=True)
