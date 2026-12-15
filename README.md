# NetWatch

NetWatch est une application locale de supervision réseau construite avec Flask et SQLite. Elle propose un inventaire d’équipements, le suivi des incidents, un journal d’activité, des rapports exportables et un moteur de vérification périodique.

> **Limite de Packet Tracer :** les hôtes simulés ne sont pas automatiquement accessibles depuis Windows. Pour des contrôles ping réels, la topologie doit être reliée à l’hôte par une passerelle ou une interface réseau accessible.

## Fonctionnalités

- Tableau de bord avec indicateurs, graphiques et alertes
- Gestion des équipements, incidents, interventions et notifications
- Rôles `Admin`, `Technicien`, `Consultation` et `Direction` (lecture seule)
- Protection CSRF des opérations de formulaire
- Rapports PDF et CSV
- Découverte ICMP des réseaux privés RFC1918 autorisés (maximum 256 adresses)
- Sondes configurables de joignabilité VPN, résolution DNS et expiration TLS
- Indicateurs de disponibilité sur les contrôles réels et MTTR dans les rapports
- Journal d’activité filtrable et exportable
- Sauvegardes SQLite téléchargeables et restauration validée
- Moteur de supervision des équipements configurés en mode `REAL`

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

Les alertes sont mises en file dans la base locale et livrées par `moteur_supervision.py`;
les échecs sont journalisés et réessayés jusqu’à cinq fois. Exécutez un seul moteur par
base SQLite. Les numéros et identifiants Twilio doivent être compatibles avec le compte,
le pays et le mode de destination activé chez le fournisseur.

## Données locales et sécurité

La base `supervision.db`, le dossier `sauvegardes/`, les environnements virtuels et les fichiers `.env` sont exclus de Git. Ils peuvent contenir des informations opérationnelles ou des données de compte. Ne les ajoutez pas au dépôt.

NetWatch est actuellement un prototype destiné à l’exécution locale. Avant toute exposition sur Internet ou utilisation en production, configurez une clé `FLASK_SECRET_KEY` forte, désactivez le mode debug, placez l’application derrière un serveur WSGI avec HTTPS, et vérifiez les politiques de sauvegarde et d’accès.
