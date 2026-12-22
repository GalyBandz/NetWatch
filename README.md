# NetWatch

NetWatch est une application locale de supervision réseau construite avec Flask et SQLite. Elle propose un inventaire d’équipements, le suivi des incidents, un journal d’activité, des rapports exportables et un moteur de vérification périodique.

> **Limite de Packet Tracer :** les hôtes simulés ne sont pas automatiquement accessibles depuis Windows. Pour des contrôles ping réels, la topologie doit être reliée à l’hôte par une passerelle ou une interface réseau accessible.

## Fonctionnalités

- Tableau de bord avec indicateurs, graphiques et alertes
- Gestion des équipements, incidents, interventions et notifications
- Commentaires et pièces jointes (PDF, JPG, PNG, TXT, LOG, CSV; 8 Mo maximum) sur les incidents
- Planification des maintenances avec attribution, détection des conflits d’horaires et suivi du statut
- Rôles `Admin`, `Technicien`, `Consultation` et `Direction` (lecture seule)
- Espaces entreprise à bases SQLite séparées, créés et suspendus par un Super Admin
- Verrouillage temporaire après cinq échecs de connexion en 15 minutes et journal de sécurité isolé par entreprise
- Protection CSRF des opérations de formulaire
- Rapports PDF, CSV et Excel (XLSX)
- Carte topologique interactive avec liaisons Ethernet, fibre, VPN ou Wi-Fi configurées par entreprise
- Carte actualisée toutes les 15 secondes avec état des liens, latence et corrélation des pannes aval
- Corrélation des alertes aval à partir de la hiérarchie amont/aval déclarée dans la topologie
- API Edge avec jetons révocables, limitation par jeton, mesures hôte et tampon local hors-ligne
- Prévisions de saturation par tendance linéaire sur sept jours de métriques Edge; les résultats restent indicatifs
- ChatOps Telegram en lecture seule pour le statut des équipements
- Découverte ICMP des réseaux privés RFC1918 autorisés (maximum 256 adresses)
- Sondes configurables de joignabilité VPN, résolution DNS et expiration TLS
- Indicateurs de disponibilité sur les contrôles réels et MTTR dans les rapports
- Journal d’activité filtrable et exportable
- Sauvegardes SQLite téléchargeables et restauration validée
- Moteur de supervision des équipements configurés en mode `REAL`

## Espaces entreprise (socle multi-tenant)

La base `supervision.db` et ses comptes existants sont conservés sans copie et
rattachés à l’espace initial dont le code de connexion est `netwatch`. Les nouvelles
entreprises sont créées depuis `/plateforme/entreprises` par le Super Admin; chaque
espace reçoit sa propre base SQLite dans `data/tenants/`. Les comptes, équipements,
incidents, journaux et sauvegardes restent isolés par espace. Le moteur parcourt
séquentiellement les espaces actifs. Un espace suspendu ne peut plus se connecter ni
être supervisé par le moteur.

Au premier démarrage, NetWatch crée un compte Super Admin. Définissez avant le
démarrage `NETWATCH_SUPERADMIN_USERNAME` et `NETWATCH_SUPERADMIN_PASSWORD` pour éviter
la génération d’un mot de passe temporaire dans le terminal. Sans ces variables, un
mot de passe fort est généré et affiché une seule fois; le Super Admin doit le changer
à sa première connexion. La connexion centrale est sur
<http://127.0.0.1:5000/plateforme/connexion>. Les clients utilisent `/login` avec leur
code entreprise, leur identifiant et leur mot de passe.

Le compte Admin d’une entreprise peut consulter le centre de sécurité sur `/securite`,
acquitter les événements et consulter les alertes de nouvelle adresse de connexion.
Le Super Admin dispose du journal central à `/plateforme/securite`; celui-ci conserve
notamment les tentatives visant des codes entreprise inexistants. Les tentatives sont
limitées par identifiant et adresse IP : cinq échecs sur une période de 15 minutes
entraînent un blocage de 15 minutes.

Dans **Topologie**, l’Admin indique explicitement l’équipement amont et l’équipement
aval. Les boucles hiérarchiques sont refusées. Une panne amont envoie une alerte
racine avec le nombre d’équipements configurés en aval; les alertes externes de ces
équipements sont corrélées tant que la panne amont persiste. La carte actualise les
états toutes les 15 secondes; une latence moyenne Edge de 200 ms ou plus est signalée
en orange. Les liens ne sont pas découverts automatiquement.

La page `/previsions` calcule une projection linéaire indicative de la saturation
CPU, mémoire et disque. Elle requiert au moins huit mesures sur sept jours et une
mesure récente; les tendances irrégulières sont ignorées. Ce calcul statistique
explicable n’est pas un modèle AIOps entraîné, et la détection d’anomalies de trafic
n’est pas encore disponible.

Cette étape ajoute l’isolation SQLite et l’administration des espaces; elle ne rend
pas encore NetWatch prêt pour une exploitation SaaS publique. La base catalogue,
l’authentification multi-facteur, les permissions personnalisées, la haute
disponibilité et la migration vers PostgreSQL restent à réaliser et à valider avant
toute exposition Internet. Gardez toutes les bases et sauvegardes hors de Git.

## Prérequis

- Python 3.10 ou plus récent
- Windows, macOS ou Linux

## Installation sous Windows

Dans PowerShell, depuis le dossier du projet :

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Puis ouvrir <http://127.0.0.1:5000>.

Au premier démarrage, NetWatch crée la base locale et affiche dans le terminal le mot de passe temporaire du compte administrateur. Changez-le dès la première connexion et ne partagez pas ce mot de passe.

Pour définir les identifiants initiaux avant la première création de la base, configurez `NETWATCH_ADMIN_USERNAME` et `NETWATCH_ADMIN_PASSWORD` dans l’environnement. Le mot de passe doit comporter au moins 12 caractères avec une minuscule, une majuscule, un chiffre et un symbole.

## Moteur de supervision

Dans une deuxième fenêtre PowerShell, activez le même environnement virtuel et lancez :

```powershell
.\.venv\Scripts\Activate.ps1
python moteur_supervision.py
```

Le moteur ne pingue que les équipements dont le mode est `REAL`. Les vérifications nécessitent une connectivité réseau réelle depuis la machine qui exécute NetWatch.

La page **Équipements → Découvrir le réseau** accepte uniquement une plage IPv4 privée
RFC1918 de 256 adresses au maximum et demande une confirmation d’autorisation avant
le scan ICMP. Les hôtes répondant au ping sont ajoutés en mode `REAL`; ARP et SNMP
ne sont pas encore pris en charge.

La page **Équipements → Sondes VPN / Cloud** permet de configurer des cibles vérifiées
à chaque cycle : une adresse RFC1918 unique pour vérifier la joignabilité à travers un
tunnel, une résolution DNS, ou un certificat HTTPS sur le port 443. La sonde VPN ne lit
pas l’état de négociation IPsec/OpenVPN; le contrôle TLS ne vérifie pas l’expiration du
nom de domaine.

Les rapports calculent la disponibilité à partir des vérifications `REAL` enregistrées
sur la période et excluent les données de démonstration. Le temps moyen de rétablissement
est calculé pour les pannes ayant un événement de rétablissement apparié. Les indicateurs
affichent `N/D` en l’absence de contrôles réels ou de rétablissements mesurables.

## Alertes externes

Les alertes de panne et de rétablissement peuvent être envoyées par SMTP ou par SMS /
WhatsApp via l’API Twilio. Configurez les variables d’environnement avant de démarrer
**le serveur Flask et le moteur**; les secrets ne sont pas enregistrés dans SQLite.
Les cibles peuvent être séparées par des virgules.

```powershell
$env:NETWATCH_ALERT_EMAIL_TO = "operations@example.com"
$env:NETWATCH_SMTP_HOST = "smtp.example.com"
$env:NETWATCH_SMTP_PORT = "587"
$env:NETWATCH_SMTP_FROM = "netwatch@example.com"
$env:NETWATCH_SMTP_USERNAME = "netwatch@example.com"
$env:NETWATCH_SMTP_PASSWORD = "<secret SMTP>"

$env:NETWATCH_ALERT_SMS_TO = "+22370000000"
$env:NETWATCH_ALERT_WHATSAPP_TO = "+22370000000"
$env:TWILIO_ACCOUNT_SID = "<identifiant Twilio>"
$env:TWILIO_AUTH_TOKEN = "<secret Twilio>"
$env:TWILIO_FROM_NUMBER = "+15005550006"
$env:TWILIO_WHATSAPP_FROM = "whatsapp:+14155238886"
```

Les alertes sont mises en file dans la base de chaque entreprise et livrées par
`moteur_supervision.py`; les échecs sont journalisés et réessayés jusqu’à cinq fois.
Exécutez un seul moteur pour le catalogue d’entreprises. Les numéros et identifiants
Twilio doivent être compatibles avec le compte,
le pays et le mode de destination activé chez le fournisseur.
Les variables `NETWATCH_ALERT_*_TO` configurent les destinataires de l’espace
`netwatch` existant. Pour un autre espace, configurez des variables dédiées telles
que `NETWATCH_CLIENT_TEST_ALERT_EMAIL_TO`, `NETWATCH_CLIENT_TEST_ALERT_SMS_TO` ou
`NETWATCH_CLIENT_TEST_ALERT_WHATSAPP_TO` (code entreprise converti en majuscules,
tirets remplacés par des soulignés). Les identifiants SMTP/Twilio restent des
identifiants de transport communs; les destinataires ne sont jamais repris d’un autre
espace.

## API Edge

Un Admin peut créer des jetons dans `/integrations/api-tokens`. Le secret complet
n’est affiché qu’à la création et seule son empreinte est conservée. Chaque entreprise
dispose de son espace API :

- `GET /api/v1/<code-entreprise>/equipements` retourne son inventaire.
- `POST /api/v1/<code-entreprise>/mesures` reçoit des valeurs JSON de CPU, mémoire,
  disque et latence pour un équipement déjà enregistré. Chaque envoi inclut un
  `sample_id` UUID stable pour rendre les reprises idempotentes. La date de collecte
  doit être ISO 8601 avec fuseau; le corps est limité à 32 Ko.
- La spécification OpenAPI est disponible dans [`docs/openapi.yaml`](./docs/openapi.yaml).

Les appels exigent `Authorization: Bearer <jeton>` et sont limités à 120 requêtes
par minute et par jeton. Révoquez tout jeton d’agent perdu ou remplacé. L’agent
Edge utilise `NETWATCH_EDGE_API_URL`, `NETWATCH_EDGE_TOKEN`,
`NETWATCH_EDGE_EQUIPMENT_ID` et garde les mesures en attente dans une base SQLite
locale (`NETWATCH_EDGE_BUFFER_DB`) lors d’une coupure. Lancez-le avec
`python edge_agent.py`; la file est rejouée dès que l’API répond de nouveau.
Le tampon par défaut est `~/.netwatch/edge-buffer.sqlite3`; les identifiants sont
fournis par variables d’environnement et ne sont pas écrits dans ce fichier.
Exemple PowerShell pour un serveur local :

```powershell
$env:NETWATCH_EDGE_API_URL = "http://127.0.0.1:5000/api/v1/netwatch/mesures"
$env:NETWATCH_EDGE_TOKEN = "<jeton créé par l’Admin>"
$env:NETWATCH_EDGE_EQUIPMENT_ID = "1"
python edge_agent.py
```

Le HTTP non chiffré est accepté uniquement sur la machine locale; utilisez HTTPS
pour un serveur distant. L’agent tamponne actuellement ses métriques d’hôte; la
collecte locale des événements de panne pendant une coupure, SNMPv3 et les webhooks
de livraison d’événements API ne sont pas encore implémentés.

### ChatOps Telegram en lecture seule

Le webhook `/webhooks/telegram/<code-entreprise>` accepte les commandes `/statut`
et `/aide` uniquement. Il vérifie le secret webhook Telegram et l’identifiant de
conversation autorisé avant de répondre. Configurez par variables d’environnement :

- Espace `netwatch` : `NETWATCH_TELEGRAM_BOT_TOKEN`,
  `NETWATCH_TELEGRAM_WEBHOOK_SECRET`, `NETWATCH_TELEGRAM_ALLOWED_CHAT_IDS` et
  `NETWATCH_TELEGRAM_ALLOWED_USER_IDS`.
- Autre espace : `NETWATCH_<CODE>_TELEGRAM_BOT_TOKEN`,
  `NETWATCH_<CODE>_TELEGRAM_WEBHOOK_SECRET` et
  `NETWATCH_<CODE>_TELEGRAM_ALLOWED_CHAT_IDS`,
  `NETWATCH_<CODE>_TELEGRAM_ALLOWED_USER_IDS` (code en majuscules, tirets remplacés
  par des soulignés).

Les deux listes d’identifiants numériques sont des valeurs séparées par des virgules.
Déclarez l’URL du webhook auprès de Telegram sur une adresse HTTPS. Les commandes
de modification du réseau, WhatsApp et les rapports hebdomadaires programmés ne
sont pas activés. L’exécution de scripts de remédiation distants n’est pas activée :
elle attend un catalogue d’actions strictement autorisées et une approbation
explicite par action; aucun script fourni par l’utilisateur n’est exécuté.

## Données locales et sécurité

La base `supervision.db`, le dossier `sauvegardes/`, les environnements virtuels et les fichiers `.env` sont exclus de Git. Ils peuvent contenir des informations opérationnelles ou des données de compte. Ne les ajoutez pas au dépôt.

NetWatch est actuellement un prototype destiné à l’exécution locale. Avant toute exposition sur Internet ou utilisation en production, configurez une clé `FLASK_SECRET_KEY` forte, désactivez le mode debug, placez l’application derrière un serveur WSGI avec HTTPS, et vérifiez les politiques de sauvegarde et d’accès.
