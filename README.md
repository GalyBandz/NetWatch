# NetWatch

NetWatch est une application locale de supervision réseau construite avec Flask et SQLite. Elle propose un inventaire d’équipements, le suivi des incidents, un journal d’activité, des rapports exportables et un moteur de vérification périodique.

> **Limite de Packet Tracer :** les hôtes simulés ne sont pas automatiquement accessibles depuis Windows. Pour des contrôles ping réels, la topologie doit être reliée à l’hôte par une passerelle ou une interface réseau accessible.

## Fonctionnalités

- Tableau de bord avec indicateurs, graphiques et alertes
- Gestion des équipements, incidents, interventions et notifications
- Rôles `Admin`, `Technicien` et `Consultation`
- Protection CSRF des opérations de formulaire
- Rapports PDF et CSV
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

## Données locales et sécurité

La base `supervision.db`, le dossier `sauvegardes/`, les environnements virtuels et les fichiers `.env` sont exclus de Git. Ils peuvent contenir des informations opérationnelles ou des données de compte. Ne les ajoutez pas au dépôt.

NetWatch est actuellement un prototype destiné à l’exécution locale. Avant toute exposition sur Internet ou utilisation en production, configurez une clé `FLASK_SECRET_KEY` forte, désactivez le mode debug, placez l’application derrière un serveur WSGI avec HTTPS, et vérifiez les politiques de sauvegarde et d’accès.
