import base64
import os
import smtplib
import ssl
from email.message import EmailMessage
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, quote
from urllib.request import Request, urlopen


class ConfigurationAlerteInvalide(RuntimeError):
    pass


def destinataires_configures(tenant_slug=None):
    destinataires = []
    prefixe = "NETWATCH_ALERT"
    if tenant_slug and tenant_slug != "netwatch":
        suffixe = tenant_slug.upper().replace("-", "_")
        prefixe = f"NETWATCH_{suffixe}_ALERT"
    for variable, canal in (
        (f"{prefixe}_EMAIL_TO", "email"),
        (f"{prefixe}_SMS_TO", "sms"),
        (f"{prefixe}_WHATSAPP_TO", "whatsapp"),
    ):
        for cible in os.environ.get(variable, "").split(","):
            cible = cible.strip()
            if cible:
                destinataires.append((canal, cible))
    return destinataires


def envoyer_alerte(canal, destinataire, titre, message):
    if canal == "email":
        _envoyer_email(destinataire, titre, message)
    elif canal == "sms":
        _envoyer_twilio(destinataire, message, whatsapp=False)
    elif canal == "whatsapp":
        _envoyer_twilio(destinataire, message, whatsapp=True)
    else:
        raise ValueError(f"Canal d’alerte inconnu : {canal}")


def _envoyer_email(destinataire, titre, message):
    serveur = os.environ.get("NETWATCH_SMTP_HOST", "").strip()
    expediteur = os.environ.get("NETWATCH_SMTP_FROM", "").strip()
    if not serveur or not expediteur:
        raise ConfigurationAlerteInvalide(
            "NETWATCH_SMTP_HOST et NETWATCH_SMTP_FROM sont requis pour l’email."
        )

    port = int(os.environ.get("NETWATCH_SMTP_PORT", "587"))
    utilisateur = os.environ.get("NETWATCH_SMTP_USERNAME", "")
    mot_de_passe = os.environ.get("NETWATCH_SMTP_PASSWORD", "")
    courriel = EmailMessage()
    courriel["Subject"] = f"NetWatch — {titre}"
    courriel["From"] = expediteur
    courriel["To"] = destinataire
    courriel.set_content(message)

    if port == 465:
        with smtplib.SMTP_SSL(
            serveur,
            port,
            timeout=8,
            context=ssl.create_default_context(),
        ) as connexion:
            if utilisateur:
                connexion.login(utilisateur, mot_de_passe)
            connexion.send_message(courriel)
        return

    with smtplib.SMTP(serveur, port, timeout=8) as connexion:
        connexion.ehlo()
        connexion.starttls(context=ssl.create_default_context())
        connexion.ehlo()
        if utilisateur:
            connexion.login(utilisateur, mot_de_passe)
        connexion.send_message(courriel)


def _envoyer_twilio(destinataire, message, whatsapp):
    compte = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    jeton = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    variable_expediteur = (
        "TWILIO_WHATSAPP_FROM" if whatsapp else "TWILIO_FROM_NUMBER"
    )
    expediteur = os.environ.get(variable_expediteur, "").strip()
    if not compte or not jeton or not expediteur:
        raise ConfigurationAlerteInvalide(
            f"TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN et {variable_expediteur} "
            "sont requis pour ce canal."
        )

    if whatsapp:
        if not expediteur.startswith("whatsapp:"):
            expediteur = f"whatsapp:{expediteur}"
        if not destinataire.startswith("whatsapp:"):
            destinataire = f"whatsapp:{destinataire}"

    identifiant_url = quote(compte, safe="")
    url = (
        "https://api.twilio.com/2010-04-01/Accounts/"
        f"{identifiant_url}/Messages.json"
    )
    donnees = urlencode({
        "From": expediteur,
        "To": destinataire,
        "Body": message,
    }).encode("utf-8")
    authentification = base64.b64encode(
        f"{compte}:{jeton}".encode("utf-8")
    ).decode("ascii")
    requete = Request(
        url,
        data=donnees,
        headers={
            "Authorization": f"Basic {authentification}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with urlopen(requete, timeout=8) as reponse:
            if reponse.status < 200 or reponse.status >= 300:
                raise URLError(f"Twilio a répondu avec le statut {reponse.status}.")
    except (HTTPError, URLError, TimeoutError) as erreur:
        raise RuntimeError(f"Échec d’envoi via Twilio : {erreur}") from erreur
