import gc
import io
import json
import os
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import app as app_module
import moteur_supervision
from alertes_externes import destinataires_configures
from netwatch_services import decouvrir_hotes, valider_plage_privee
from prediction import prevoir_saturation
from reporting import calculer_indicateurs, creer_rapport_excel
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
    def test_saturation_forecast_requires_a_recent_week_of_reliable_data(self):
        maintenant = datetime(2026, 12, 22, 10, tzinfo=timezone.utc)
        echantillons = []
        for jour in range(8):
            echantillons.append({
                "collecte_le": (
                    maintenant - timedelta(days=7 - jour)
                ).isoformat(),
                "disk_percent": 80 + jour * 2,
                "cpu_percent": 40,
            })

        previsions = prevoir_saturation(echantillons, maintenant)

        self.assertEqual(len(previsions), 1)
        self.assertEqual(previsions[0]["metrique"], "disk_percent")
        self.assertAlmostEqual(previsions[0]["heures_estimees"], 12.0, places=1)
        self.assertAlmostEqual(previsions[0]["qualite_tendance"], 1.0, places=3)
        self.assertEqual(prevoir_saturation(echantillons[:6], maintenant), [])
        echantillons[-1]["collecte_le"] = (
            maintenant - timedelta(days=2)
        ).isoformat()
        self.assertEqual(prevoir_saturation(echantillons, maintenant), [])

    def test_excel_report_contains_summary_and_neutralizes_formula_cells(self):
        donnee = {
            "disponibilite": 75.0,
            "controles_reels": 4,
            "total_pannes": 1,
            "total_retablissements": 1,
            "indisponibilite_minutes": 10.0,
            "temps_retablissement_moyen": 10.0,
            "incidents_ouverts": 2,
            "total_equipements": 3,
            "evenements": [
                {
                    "equipement_nom": "Routeur",
                    "type_evenement": "Panne",
                    "description": "=HYPERLINK(\"https://example.invalid\")",
                    "date_evenement": "2026-01-01 10:00:00",
                }
            ],
        }
        fichier = creer_rapport_excel(
            donnee,
            7,
            datetime(2026, 1, 1),
            datetime(2026, 1, 8),
        )
        import openpyxl

        classeur = openpyxl.load_workbook(fichier, data_only=False)
        self.assertEqual(classeur.sheetnames, ["Synthèse", "Événements"])
        self.assertEqual(classeur["Synthèse"]["B5"].value, 75.0)
        self.assertEqual(
            classeur["Événements"]["C2"].value,
            "'=HYPERLINK(\"https://example.invalid\")",
        )
        self.assertNotEqual(classeur["Événements"]["C2"].data_type, "f")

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

    def test_tenant_alerts_do_not_inherit_another_tenants_recipients(self):
        with patch.dict(
            os.environ,
            {
                "NETWATCH_ALERT_EMAIL_TO": "legacy@example.com",
                "NETWATCH_CLIENT_TEST_ALERT_EMAIL_TO": "client@example.com",
            },
            clear=True,
        ):
            self.assertEqual(
                destinataires_configures("client-test"),
                [("email", "client@example.com")],
            )
            self.assertEqual(
                destinataires_configures("netwatch"),
                [("email", "legacy@example.com")],
            )

    def test_state_changes_commit_and_are_queued_for_the_engine(self):
        ancien_chemin = app_module.DB_PATH
        ancien_catalogue = app_module.TENANT_CATALOG_PATH
        ancien_dossier_tenants = app_module.TENANT_DATA_DIR
        ancien_catalogue_initialise = app_module.CATALOG_INITIALIZED_PATH
        ancien_etat_initialisation = app_module.INITIALISATION_DB_EN_COURS
        fichier_temporaire = tempfile.NamedTemporaryFile(
            suffix=".db",
            delete=False,
        )
        chemin_temporaire = Path(fichier_temporaire.name)
        fichier_temporaire.close()
        try:
            app_module.DB_PATH = chemin_temporaire
            app_module.TENANT_CATALOG_PATH = chemin_temporaire.parent / (
                chemin_temporaire.stem + "_catalogue.db"
            )
            app_module.TENANT_DATA_DIR = chemin_temporaire.parent / (
                chemin_temporaire.stem + "_tenants"
            )
            app_module.CATALOG_INITIALIZED_PATH = None
            app_module.INITIALISATION_DB_EN_COURS = False
            with patch.dict(os.environ, {
                "NETWATCH_ADMIN_USERNAME": "testadmin",
                "NETWATCH_ADMIN_PASSWORD": "TestAdmin123!Secure",
                "NETWATCH_SUPERADMIN_USERNAME": "testplatform",
                "NETWATCH_SUPERADMIN_PASSWORD": "TestPlatform123!Secure",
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
                rapport_excel = client.get("/rapports/excel")
                self.assertEqual(
                    rapport_excel.mimetype,
                    "application/vnd.openxmlformats-officedocument."
                    "spreadsheetml.sheet",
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
            app_module.TENANT_CATALOG_PATH = ancien_catalogue
            app_module.TENANT_DATA_DIR = ancien_dossier_tenants
            app_module.CATALOG_INITIALIZED_PATH = ancien_catalogue_initialise
            app_module.INITIALISATION_DB_EN_COURS = ancien_etat_initialisation
            gc.collect()
            chemin_temporaire.unlink(missing_ok=True)


class MultiTenantTests(unittest.TestCase):
    def test_platform_creates_separate_database_and_tenant_login_uses_it(self):
        ancien_chemin = app_module.DB_PATH
        ancien_catalogue = app_module.TENANT_CATALOG_PATH
        ancien_dossier_tenants = app_module.TENANT_DATA_DIR
        ancien_catalogue_initialise = app_module.CATALOG_INITIALIZED_PATH
        ancien_etat_initialisation = app_module.INITIALISATION_DB_EN_COURS
        repertoire_temporaire = tempfile.TemporaryDirectory()
        racine = Path(repertoire_temporaire.name)
        chemin_legacy = racine / "supervision.db"
        app_module.DB_PATH = chemin_legacy
        app_module.TENANT_CATALOG_PATH = racine / "catalogue.db"
        app_module.TENANT_DATA_DIR = racine / "tenants"
        app_module.CATALOG_INITIALIZED_PATH = None
        app_module.INITIALISATION_DB_EN_COURS = False
        ancienne_config_test = app_module.app.config.get("TESTING")
        app_module.app.config["TESTING"] = True

        identifiant_platforme = "TestPlatformAdmin123!"
        mot_de_passe_entreprise = "TenantAdmin123!Secure"
        try:
            with patch.dict(
                os.environ,
                {
                    "NETWATCH_ADMIN_USERNAME": "legacyadmin",
                    "NETWATCH_ADMIN_PASSWORD": "LegacyAdmin123!Secure",
                    "NETWATCH_SUPERADMIN_USERNAME": "platformadmin",
                    "NETWATCH_SUPERADMIN_PASSWORD": identifiant_platforme,
                },
                clear=False,
            ):
                app_module.initialiser_db()
                with closing(app_module.connecter_db()) as db:
                    with db:
                        db.execute(
                            """
                            INSERT INTO equipements (
                                nom, type, ip, vlan, statut, mode
                            ) VALUES (
                                'Équipement historique', 'Serveur',
                                '192.168.10.99', 'Réseau', 'Disponible', 'DEMO'
                            )
                            """
                        )

                plateforme = app_module.app.test_client()
                plateforme.get("/plateforme/connexion")
                with plateforme.session_transaction() as session:
                    csrf = session["csrf_token"]
                for _ in range(app_module.TENTATIVES_AUTH_MAX):
                    response = plateforme.post(
                        "/plateforme/connexion",
                        data={
                            "csrf_token": csrf,
                            "nom_utilisateur": "compte-inexistant",
                            "mot_de_passe": "mauvais",
                        },
                    )
                    self.assertEqual(response.status_code, 200)
                response = plateforme.post(
                    "/plateforme/connexion",
                    data={
                        "csrf_token": csrf,
                        "nom_utilisateur": "compte-inexistant",
                        "mot_de_passe": "mauvais",
                    },
                )
                self.assertEqual(response.status_code, 200)
                with closing(app_module.connecter_catalogue()) as catalogue:
                    tentative = catalogue.execute(
                        """
                        SELECT echecs, bloque_jusqua
                        FROM tentatives_auth_plateforme
                        WHERE nom_utilisateur = ?
                        """,
                        ("compte-inexistant",),
                    ).fetchone()
                    evenements = catalogue.execute(
                        """
                        SELECT COUNT(*) FROM evenements_securite_plateforme
                        WHERE nom_utilisateur = ?
                        """,
                        ("compte-inexistant",),
                    ).fetchone()[0]
                self.assertEqual(tentative["echecs"], app_module.TENTATIVES_AUTH_MAX)
                self.assertTrue(tentative["bloque_jusqua"])
                self.assertEqual(evenements, app_module.TENTATIVES_AUTH_MAX)
                with closing(app_module.connecter_catalogue()) as catalogue:
                    self.assertFalse(
                        app_module._valider_tentative_auth(
                            catalogue,
                            "plateforme",
                            "compte-inexistant",
                            "127.0.0.1",
                            datetime.now() + timedelta(minutes=16),
                        )
                    )

                plateforme.get("/plateforme/connexion")
                with plateforme.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = plateforme.post(
                    "/plateforme/connexion",
                    data={
                        "csrf_token": csrf,
                        "nom_utilisateur": "platformadmin",
                        "mot_de_passe": identifiant_platforme,
                    },
                )
                self.assertEqual(response.status_code, 302)
                self.assertEqual(
                    plateforme.get("/plateforme/securite").status_code,
                    200,
                )

                self.assertEqual(
                    plateforme.get("/plateforme/entreprises").status_code,
                    200,
                )
                with plateforme.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = plateforme.post(
                    "/plateforme/entreprises",
                    data={
                        "csrf_token": csrf,
                        "nom": "Entreprise de test",
                        "slug": "client-test",
                        "nom_complet": "Administrateur Client",
                        "nom_utilisateur": "legacyadmin",
                        "mot_de_passe": mot_de_passe_entreprise,
                    },
                )
                self.assertEqual(response.status_code, 302)

                tenant = app_module.rechercher_tenant(slug="client-test")
                self.assertIsNotNone(tenant)
                chemin_tenant = app_module.chemin_db_tenant(tenant)
                self.assertNotEqual(chemin_tenant, chemin_legacy)
                self.assertTrue(chemin_tenant.is_file())
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        utilisateurs = db.execute(
                            "SELECT nom_utilisateur FROM utilisateurs"
                        ).fetchall()
                        equipements = db.execute(
                            "SELECT nom FROM equipements"
                        ).fetchall()
                self.assertEqual(
                    [utilisateur["nom_utilisateur"] for utilisateur in utilisateurs],
                    ["legacyadmin"],
                )
                self.assertEqual(equipements, [])
                self.assertNotIn(
                    "Équipement historique",
                    [equipement["nom"] for equipement in equipements],
                )

                client = app_module.app.test_client()
                client.get("/login")
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                for _ in range(app_module.TENTATIVES_AUTH_MAX):
                    response = client.post(
                        "/login",
                        data={
                            "csrf_token": csrf,
                            "slug_entreprise": "client-test",
                            "nom_utilisateur": "compte-inexistant",
                            "mot_de_passe": "mauvais",
                        },
                    )
                    self.assertEqual(response.status_code, 200)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        tentatives = db.execute(
                            """
                            SELECT echecs, bloque_jusqua FROM tentatives_auth
                            WHERE nom_utilisateur = ?
                            """,
                            ("compte-inexistant",),
                        ).fetchone()
                        nombre_evenements = db.execute(
                            """
                            SELECT COUNT(*) FROM evenements_securite
                            WHERE nom_utilisateur = ?
                            """,
                            ("compte-inexistant",),
                        ).fetchone()[0]
                self.assertEqual(
                    tentatives["echecs"],
                    app_module.TENTATIVES_AUTH_MAX,
                )
                self.assertTrue(tentatives["bloque_jusqua"])
                self.assertEqual(
                    nombre_evenements,
                    app_module.TENTATIVES_AUTH_MAX,
                )
                response = client.post(
                    "/login",
                    data={
                        "csrf_token": csrf,
                        "slug_entreprise": "client-test",
                        "nom_utilisateur": "legacyadmin",
                        "mot_de_passe": mot_de_passe_entreprise,
                    },
                )
                self.assertEqual(response.status_code, 302)
                with client.session_transaction() as session:
                    self.assertEqual(session["tenant_id"], tenant["id"])
                    self.assertEqual(session["tenant_slug"], "client-test")

                    self.assertEqual(
                        client.get("/plateforme/entreprises").status_code,
                        302,
                    )
                page = client.get("/equipements")
                self.assertEqual(page.status_code, 302)
                self.assertIn("/compte/mot-de-passe", page.headers["Location"])
                client.get("/compte/mot-de-passe")
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = client.post(
                    "/compte/mot-de-passe",
                    data={
                        "csrf_token": csrf,
                        "mot_de_passe_actuel": mot_de_passe_entreprise,
                        "nouveau_mot_de_passe": "TenantUpdated123!Secure",
                        "confirmation": "TenantUpdated123!Secure",
                    },
                )
                self.assertEqual(response.status_code, 302)
                page = client.get("/equipements")
                self.assertEqual(page.status_code, 200)
                self.assertNotIn(
                    "Équipement historique",
                    page.get_data(as_text=True),
                )
                class ReponseTelegram:
                    status = 200

                    def __enter__(self):
                        return self

                    def __exit__(self, *_):
                        return False

                    def read(self):
                        return b'{"ok":true}'

                configuration_telegram = {
                    "NETWATCH_CLIENT_TEST_TELEGRAM_BOT_TOKEN": "bot-secret-test",
                    "NETWATCH_CLIENT_TEST_TELEGRAM_WEBHOOK_SECRET": "webhook-secret-test",
                    "NETWATCH_CLIENT_TEST_TELEGRAM_ALLOWED_CHAT_IDS": "12345",
                    "NETWATCH_CLIENT_TEST_TELEGRAM_ALLOWED_USER_IDS": "321",
                }
                entete_telegram = {
                    "X-Telegram-Bot-Api-Secret-Token": "webhook-secret-test",
                }
                message_telegram = {
                    "message": {
                        "chat": {"id": 12345},
                        "from": {"id": 321},
                        "text": "/statut",
                    }
                }
                with patch.dict(os.environ, configuration_telegram, clear=False):
                    response = client.post(
                        "/webhooks/telegram/client-test",
                        json=message_telegram,
                        headers={
                            "X-Telegram-Bot-Api-Secret-Token": "invalid",
                        },
                    )
                    self.assertEqual(response.status_code, 403)
                    response = client.post(
                        "/webhooks/telegram/client-test",
                        json={
                            "message": {
                                "chat": {"id": 99999},
                                "from": {"id": 321},
                                "text": "/statut",
                            }
                        },
                        headers=entete_telegram,
                    )
                    self.assertEqual(response.status_code, 403)
                    response = client.post(
                        "/webhooks/telegram/client-test",
                        json={
                            "message": {
                                "chat": {"id": 12345},
                                "from": {"id": 99999},
                                "text": "/statut",
                            }
                        },
                        headers=entete_telegram,
                    )
                    self.assertEqual(response.status_code, 403)
                    with patch.object(
                        app_module.urllib.request,
                        "urlopen",
                        return_value=ReponseTelegram(),
                    ) as envoyer_telegram:
                        response = client.post(
                            "/webhooks/telegram/client-test",
                            json=message_telegram,
                            headers=entete_telegram,
                        )
                    self.assertEqual(response.status_code, 200)
                    message_envoye = json.loads(
                        envoyer_telegram.call_args.args[0].data
                    )["text"]
                    self.assertIn("Équipements : 0", message_envoye)
                    self.assertIn("Incidents ouverts : 0", message_envoye)
                    with patch.object(
                        app_module.urllib.request,
                        "urlopen",
                        return_value=ReponseTelegram(),
                    ) as envoyer_telegram:
                        response = client.post(
                            "/webhooks/telegram/client-test",
                            json={
                                "message": {
                                    "chat": {"id": 12345},
                                    "from": {"id": 321},
                                    "text": "/redemarrer serveur-compta",
                                }
                            },
                            headers=entete_telegram,
                        )
                    self.assertEqual(response.status_code, 200)
                    reponse_commande = json.loads(
                        envoyer_telegram.call_args.args[0].data
                    )["text"]
                    self.assertIn("aucune action distante", reponse_commande)
                page_topologie = client.get("/topologie")
                self.assertEqual(page_topologie.status_code, 200)
                self.assertEqual(client.get("/previsions").status_code, 200)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        with db:
                            db.executemany(
                                """
                                INSERT INTO equipements (
                                    nom, type, ip, vlan, statut, mode
                                ) VALUES (?, ?, ?, ?, 'Disponible', 'DEMO')
                                """,
                                [
                                    ("Routeur A", "Routeur", "192.168.10.1", "Réseau"),
                                    ("Switch A", "Switch", "192.168.10.2", "VLAN 10"),
                                ],
                            )
                    with closing(app_module.connecter_db()) as db:
                        equipements_topologie = db.execute(
                            "SELECT id FROM equipements ORDER BY id"
                        ).fetchall()
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                liaison_formulaire = {
                    "csrf_token": csrf,
                    "parent_id": str(equipements_topologie[0]["id"]),
                    "child_id": str(equipements_topologie[1]["id"]),
                    "type_liaison": "Ethernet",
                    "etiquette": "Lien principal",
                    "capacite": "1 Gbit/s",
                }
                response = client.post(
                    "/topologie/liaisons",
                    data=liaison_formulaire,
                )
                self.assertEqual(response.status_code, 302)
                page_topologie = client.get("/topologie")
                contenu_topologie = page_topologie.get_data(as_text=True)
                self.assertIn("<svg", contenu_topologie)
                self.assertIn("<line", contenu_topologie)
                self.assertIn("Lien principal", contenu_topologie)
                etat_topologie = client.get("/topologie/etat")
                self.assertEqual(etat_topologie.status_code, 200)
                self.assertEqual(
                    etat_topologie.get_json()["liaisons"][0]["status"],
                    "up",
                )
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        liaison_id = db.execute(
                            "SELECT id FROM equipement_liaisons"
                        ).fetchone()["id"]
                        with db:
                            api_token_id = db.execute(
                                """
                                INSERT INTO api_tokens (
                                    libelle, prefixe, empreinte, cree_par, cree_le
                                ) VALUES (
                                    'Test topologie', 'nwt_topology',
                                    'empreinte-test-topologie', 1,
                                    '2026-12-22 09:00:00'
                                )
                                """
                            ).lastrowid
                            db.execute(
                                """
                                INSERT INTO mesures_agents (
                                    equipement_id, api_token_id, sample_id,
                                    collecte_le, recue_le, latency_ms
                                ) VALUES (?, ?, ?, '2026-12-22T09:00:00+00:00',
                                          '2026-12-22T09:00:00+00:00', 250)
                                """,
                                (
                                    equipements_topologie[0]["id"],
                                    api_token_id,
                                    "00000000-0000-4000-8000-000000000099",
                                ),
                            )
                etat_topologie = client.get("/topologie/etat").get_json()
                self.assertEqual(etat_topologie["liaisons"][0]["status"], "warning")
                self.assertEqual(etat_topologie["liaisons"][0]["latency_ms"], 250.0)
                with app_module.contexte_base_tenant(chemin_legacy):
                    with closing(app_module.connecter_db()) as db:
                        liaisons_autre_entreprise = db.execute(
                            "SELECT COUNT(*) FROM equipement_liaisons"
                        ).fetchone()[0]
                self.assertEqual(liaisons_autre_entreprise, 0)
                response = client.post(
                    "/topologie/liaisons",
                    data=liaison_formulaire,
                    follow_redirects=True,
                )
                self.assertIn(
                    "Une liaison existe déjà",
                    response.get_data(as_text=True),
                )
                liaison_cyclique = {
                    **liaison_formulaire,
                    "parent_id": str(equipements_topologie[1]["id"]),
                    "child_id": str(equipements_topologie[0]["id"]),
                }
                response = client.post(
                    "/topologie/liaisons",
                    data=liaison_cyclique,
                    follow_redirects=True,
                )
                self.assertIn(
                    "créerait une boucle",
                    response.get_data(as_text=True),
                )
                with patch.dict(
                    os.environ,
                    {"NETWATCH_ALERT_EMAIL_TO": "ops@example.com"},
                    clear=False,
                ):
                    with app_module.contexte_base_tenant(chemin_tenant):
                        app_module.traiter_changement_etat(
                            equipements_topologie[0]["id"],
                            "En panne",
                            "routeur hors ligne",
                        )
                        etat_topologie = client.get("/topologie/etat").get_json()
                        self.assertEqual(
                            etat_topologie["liaisons"][0]["status"],
                            "down",
                        )
                        app_module.traiter_changement_etat(
                            equipements_topologie[1]["id"],
                            "En panne",
                            "switch en aval hors ligne",
                        )
                        app_module.traiter_changement_etat(
                            equipements_topologie[1]["id"],
                            "Disponible",
                            "switch rétabli",
                        )
                        app_module.traiter_changement_etat(
                            equipements_topologie[0]["id"],
                            "Disponible",
                            "routeur rétabli",
                        )
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        alerte_racine = db.execute(
                            """
                            SELECT COUNT(*) FROM alertes_externes
                            WHERE titre = 'Panne racine détectée'
                              AND message LIKE '%Routeur A%'
                            """
                        ).fetchone()[0]
                        alerte_aval = db.execute(
                            """
                            SELECT COUNT(*) FROM alertes_externes
                            WHERE titre = 'Panne détectée'
                              AND message LIKE '%Switch A%'
                            """
                        ).fetchone()[0]
                        activite_corrigee = db.execute(
                            """
                            SELECT COUNT(*) FROM journal_activites
                            WHERE message = 'Alerte aval corrélée'
                            """
                        ).fetchone()[0]
                self.assertEqual(alerte_racine, 1)
                self.assertEqual(alerte_aval, 0)
                self.assertEqual(activite_corrigee, 1)
                response = client.post(
                    f"/topologie/liaisons/{liaison_id}/supprimer",
                    data={"csrf_token": csrf},
                )
                self.assertEqual(response.status_code, 302)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        nombre_liaisons = db.execute(
                            "SELECT COUNT(*) FROM equipement_liaisons"
                        ).fetchone()[0]
                self.assertEqual(nombre_liaisons, 0)
                page_jetons = client.get("/integrations/api-tokens")
                self.assertEqual(page_jetons.status_code, 200)
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = client.post(
                    "/integrations/api-tokens",
                    data={
                        "csrf_token": csrf,
                        "libelle": "Agent de test",
                    },
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                html_jeton = response.get_data(as_text=True)
                jeton = html_jeton.split(
                    '<code class="api-token-value">', 1
                )[1].split("</code>", 1)[0]
                self.assertTrue(jeton.startswith("nwt_"))
                self.assertNotIn(
                    jeton,
                    client.get("/integrations/api-tokens").get_data(as_text=True),
                )
                autorisation = {"Authorization": f"Bearer {jeton}"}
                response = client.get(
                    "/api/v1/client-test/equipements",
                    headers=autorisation,
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["tenant"], "client-test")
                self.assertEqual(len(response.get_json()["equipements"]), 2)
                self.assertEqual(
                    client.get(
                        "/api/v1/netwatch/equipements",
                        headers=autorisation,
                    ).status_code,
                    401,
                )
                echantillon_api = {
                    "equipement_id": equipements_topologie[0]["id"],
                    "sample_id": "00000000-0000-4000-8000-000000000001",
                    "collecte_le": "2026-01-01T10:00:00Z",
                    "metriques": {
                        "cpu_percent": 45.5,
                        "memory_percent": 68,
                        "disk_percent": 75,
                        "latency_ms": 3.2,
                    },
                }
                response = client.post(
                    "/api/v1/client-test/mesures",
                    headers=autorisation,
                    json=echantillon_api,
                )
                self.assertEqual(response.status_code, 201)
                mesure_id = response.get_json()["id"]
                reponse_rejouee = client.post(
                    "/api/v1/client-test/mesures",
                    headers=autorisation,
                    json=echantillon_api,
                )
                self.assertEqual(reponse_rejouee.status_code, 200)
                self.assertEqual(reponse_rejouee.get_json()["id"], mesure_id)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        mesure = db.execute(
                            """
                            SELECT cpu_percent, memory_percent, disk_percent,
                                   latency_ms
                            FROM mesures_agents WHERE id = ?
                            """,
                            (mesure_id,),
                        ).fetchone()
                self.assertEqual(
                    tuple(mesure),
                    (45.5, 68.0, 75.0, 3.2),
                )
                response = client.post(
                    "/api/v1/client-test/mesures",
                    headers=autorisation,
                    json={
                        "equipement_id": equipements_topologie[0]["id"],
                        "sample_id": "00000000-0000-4000-8000-000000000002",
                        "metriques": {"cpu_percent": 101},
                    },
                )
                self.assertEqual(response.status_code, 400)
                response = client.post(
                    "/api/v1/client-test/mesures",
                    headers=autorisation,
                    json={
                        "equipement_id": equipements_topologie[0]["id"],
                        "sample_id": "00000000-0000-4000-8000-000000000003",
                        "collecte_le": 123,
                        "metriques": {"cpu_percent": 50},
                    },
                )
                self.assertEqual(response.status_code, 400)
                with patch.object(
                    app_module,
                    "LIMITE_REQUETES_API_PAR_MINUTE",
                    5,
                ):
                    limite = client.get(
                        "/api/v1/client-test/equipements",
                        headers=autorisation,
                    )
                self.assertEqual(limite.status_code, 429)
                self.assertIn("Retry-After", limite.headers)
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        token_id = db.execute(
                            "SELECT id FROM api_tokens WHERE libelle = 'Agent de test'"
                        ).fetchone()["id"]
                response = client.post(
                    f"/integrations/api-tokens/{token_id}/revoquer",
                    data={"csrf_token": csrf},
                )
                self.assertEqual(response.status_code, 302)
                self.assertEqual(
                    client.get(
                        "/api/v1/client-test/equipements",
                        headers=autorisation,
                    ).status_code,
                    401,
                )
                self.assertEqual(client.get("/securite").status_code, 200)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        evenement = db.execute(
                            """
                            SELECT id FROM evenements_securite
                            WHERE type_evenement = 'Blocage temporaire'
                            ORDER BY id LIMIT 1
                            """
                        ).fetchone()
                        ip_initiale = db.execute(
                            """
                            SELECT derniere_adresse_ip FROM utilisateurs
                            WHERE nom_utilisateur = 'legacyadmin'
                            """
                        ).fetchone()["derniere_adresse_ip"]
                self.assertIsNotNone(evenement)
                self.assertEqual(ip_initiale, "127.0.0.1")
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = client.post(
                    f"/securite/evenements/{evenement['id']}/acquitter",
                    data={"csrf_token": csrf},
                )
                self.assertEqual(response.status_code, 302)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        acquitte = db.execute(
                            "SELECT acquitte FROM evenements_securite WHERE id = ?",
                            (evenement["id"],),
                        ).fetchone()["acquitte"]
                self.assertEqual(acquitte, 1)

                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                client.post("/logout", data={"csrf_token": csrf})
                client.get("/login")
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = client.post(
                    "/login",
                    data={
                        "csrf_token": csrf,
                        "slug_entreprise": "client-test",
                        "nom_utilisateur": "legacyadmin",
                        "mot_de_passe": "TenantUpdated123!Secure",
                    },
                    environ_overrides={"REMOTE_ADDR": "192.0.2.55"},
                )
                self.assertEqual(response.status_code, 302)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        nouvel_evenement = db.execute(
                            """
                            SELECT adresse_ip FROM evenements_securite
                            WHERE type_evenement = 'Nouvelle adresse de connexion'
                            ORDER BY id DESC LIMIT 1
                            """
                        ).fetchone()
                self.assertEqual(nouvel_evenement["adresse_ip"], "192.0.2.55")

                incident_id = None
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        with db:
                            curseur = db.execute(
                                """
                                INSERT INTO incidents (
                                    equipement, message, niveau, date_creation,
                                    statut, priorite
                                ) VALUES (
                                    'Serveur client', 'Lien instable', 'Critique',
                                    '2026-12-22 08:00:00', 'Ouvert', 'Élevée'
                                )
                                """
                            )
                            incident_id = curseur.lastrowid

                page = client.get(f"/interventions/{incident_id}")
                self.assertEqual(page.status_code, 200)
                self.assertIn("Commentaires de suivi", page.get_data(as_text=True))
                with client.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = client.post(
                    f"/incidents/{incident_id}/commentaires",
                    data={"csrf_token": csrf, "contenu": "Vérification en cours."},
                )
                self.assertEqual(response.status_code, 302)

                response = client.post(
                    f"/incidents/{incident_id}/pieces-jointes",
                    data={
                        "csrf_token": csrf,
                        "fichier": (io.BytesIO(b"contenu refuse"), "script.exe"),
                    },
                    content_type="multipart/form-data",
                )
                self.assertEqual(response.status_code, 302)
                limite_requete = app_module.app.config["MAX_CONTENT_LENGTH"]
                self.assertEqual(limite_requete, 8 * 1024 * 1024)
                app_module.app.config["MAX_CONTENT_LENGTH"] = 1024
                try:
                    response = client.post(
                        f"/incidents/{incident_id}/pieces-jointes",
                        data={
                            "csrf_token": csrf,
                            "fichier": (
                                io.BytesIO(b"x" * 2048),
                                "trop-volumineux.txt",
                            ),
                        },
                        content_type="multipart/form-data",
                    )
                finally:
                    app_module.app.config["MAX_CONTENT_LENGTH"] = limite_requete
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.headers["Location"].endswith("/incidents"))
                response = client.post(
                    f"/incidents/{incident_id}/pieces-jointes",
                    data={
                        "csrf_token": csrf,
                        "fichier": (io.BytesIO(b"rapport de test"), "rapport.txt"),
                    },
                    content_type="multipart/form-data",
                )
                self.assertEqual(response.status_code, 302)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        piece = db.execute(
                            """
                            SELECT id FROM incident_pieces_jointes
                            WHERE incident_id = ?
                            """,
                            (incident_id,),
                        ).fetchone()
                        responsable = db.execute(
                            "SELECT id FROM utilisateurs WHERE nom_utilisateur = ?",
                            ("legacyadmin",),
                        ).fetchone()["id"]
                telechargement = client.get(
                    f"/incidents/{incident_id}/pieces-jointes/{piece['id']}"
                )
                self.assertEqual(telechargement.status_code, 200)
                self.assertEqual(telechargement.data, b"rapport de test")
                telechargement.close()

                debut = datetime.now() + timedelta(days=1)
                debut = debut.replace(second=0, microsecond=0)
                fin = debut + timedelta(hours=2)
                donnees_maintenance = {
                    "csrf_token": csrf,
                    "titre": "Maintenance serveur",
                    "description": "Mise à jour planifiée",
                    "commence_le": debut.strftime("%Y-%m-%dT%H:%M"),
                    "termine_le": fin.strftime("%Y-%m-%dT%H:%M"),
                    "responsable_id": str(responsable),
                }
                page = client.get("/maintenances")
                self.assertEqual(page.status_code, 200)
                response = client.post(
                    "/maintenances/creer",
                    data=donnees_maintenance,
                )
                self.assertEqual(response.status_code, 302)
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        maintenance_id = db.execute(
                            "SELECT id FROM maintenances"
                        ).fetchone()["id"]
                response = client.post(
                    f"/maintenances/{maintenance_id}/statut",
                    data={"csrf_token": csrf, "statut": "En cours"},
                )
                self.assertEqual(response.status_code, 302)
                response = client.post(
                    f"/maintenances/{maintenance_id}/statut",
                    data={"csrf_token": csrf, "statut": "Planifiée"},
                    follow_redirects=True,
                )
                self.assertEqual(response.status_code, 200)
                self.assertIn("Transition de statut", response.get_data(as_text=True))
                response = client.post(
                    "/maintenances/creer",
                    data=donnees_maintenance,
                    follow_redirects=True,
                )
                self.assertEqual(response.status_code, 200)
                self.assertIn("déjà une maintenance", response.get_data(as_text=True))
                with app_module.contexte_base_tenant(chemin_tenant):
                    with closing(app_module.connecter_db()) as db:
                        maintenances = db.execute(
                            "SELECT id, statut FROM maintenances"
                        ).fetchall()
                self.assertEqual(len(maintenances), 1)
                self.assertEqual(maintenances[0]["statut"], "En cours")

                plateforme.get("/plateforme/entreprises")
                with plateforme.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = plateforme.post(
                    f"/plateforme/entreprises/{tenant['id']}/statut",
                    data={"csrf_token": csrf, "actif": "0"},
                )
                self.assertEqual(response.status_code, 302)
                response = client.get("/equipements")
                self.assertEqual(response.status_code, 302)
                self.assertIn("/login", response.headers["Location"])

                legacy = app_module.app.test_client()
                legacy.get("/login")
                with legacy.session_transaction() as session:
                    csrf = session["csrf_token"]
                response = legacy.post(
                    "/login",
                    data={
                        "csrf_token": csrf,
                        "slug_entreprise": "netwatch",
                        "nom_utilisateur": "legacyadmin",
                        "mot_de_passe": "LegacyAdmin123!Secure",
                    },
                )
                self.assertEqual(response.status_code, 302)
                with legacy.session_transaction() as session:
                    self.assertEqual(session["tenant_slug"], "netwatch")
        finally:
            app_module.DB_PATH = ancien_chemin
            app_module.TENANT_CATALOG_PATH = ancien_catalogue
            app_module.TENANT_DATA_DIR = ancien_dossier_tenants
            app_module.CATALOG_INITIALIZED_PATH = ancien_catalogue_initialise
            app_module.INITIALISATION_DB_EN_COURS = ancien_etat_initialisation
            app_module.app.config["TESTING"] = ancienne_config_test
            gc.collect()
            repertoire_temporaire.cleanup()

    def test_monitoring_engine_runs_each_active_tenant_database(self):
        bases = [
            Path("netwatch-default.db"),
            Path("netwatch-client.db"),
        ]
        entreprises = [
            {"id": 1, "slug": "netwatch", "nom": "NetWatch"},
            {"id": 2, "slug": "client-test", "nom": "Client test"},
        ]
        bases_visitees = []
        files_traitees = []

        options_demo = []

        def noter_cycle(**kwargs):
            bases_visitees.append(app_module.chemin_db_actuel())
            options_demo.append(kwargs["charger_donnees_demo"])

        def noter_file():
            files_traitees.append(app_module.chemin_db_actuel())

        with (
            patch.object(app_module, "initialiser_catalogue"),
            patch.object(app_module, "tenants_actifs", return_value=entreprises),
            patch.object(
                app_module,
                "chemin_db_tenant",
                side_effect=bases,
            ),
            patch.object(moteur_supervision, "cycle_verification", side_effect=noter_cycle),
            patch.object(moteur_supervision, "traiter_file_alertes", side_effect=noter_file),
        ):
            moteur_supervision.cycle_tous_tenants()

        self.assertEqual(bases_visitees, bases)
        self.assertEqual(options_demo, [True, False])
        self.assertEqual(files_traitees, bases)
