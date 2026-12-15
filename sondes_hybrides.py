import ipaddress
import socket
import ssl
from datetime import datetime, timezone

from netwatch_services import RESEAUX_PRIVES_AUTORISES, sonder_adresse


TYPES_SONDES = ("VPN", "TLS", "DNS")


def valider_sonde(type_sonde, cible):
    if type_sonde not in TYPES_SONDES:
        raise ValueError("Type de sonde invalide.")
    cible = cible.strip().rstrip(".")
    if not cible or len(cible) > 253:
        raise ValueError("La cible est obligatoire et limitée à 253 caractères.")

    try:
        adresse = ipaddress.ip_address(cible)
    except ValueError:
        adresse = None

    if type_sonde == "VPN":
        if not isinstance(adresse, ipaddress.IPv4Address) or not any(
            adresse in reseau for reseau in RESEAUX_PRIVES_AUTORISES
        ):
            raise ValueError(
                "La sonde VPN doit viser une adresse IPv4 privée dans le réseau distant."
            )
    else:
        if adresse is not None:
            raise ValueError("Les sondes DNS et TLS nécessitent un nom de domaine.")
        try:
            cible = cible.encode("idna").decode("ascii")
        except UnicodeError as erreur:
            raise ValueError("Le nom de domaine n’est pas valide.") from erreur
        if any(
            not etiquette
            or len(etiquette) > 63
            or etiquette.startswith("-")
            or etiquette.endswith("-")
            or not all(caractere.isalnum() or caractere == "-" for caractere in etiquette)
            for etiquette in cible.split(".")
        ):
            raise ValueError("Le nom de domaine n’est pas valide.")
    return cible


def sonder_service(type_sonde, cible):
    cible = valider_sonde(type_sonde, cible)
    if type_sonde == "VPN":
        accessible = sonder_adresse(cible)
        if accessible:
            return "Disponible", "La cible du réseau distant répond au ping."
        return "En panne", "Aucune réponse de la cible du tunnel VPN."

    if type_sonde == "DNS":
        try:
            adresses = sorted({
                resultat[4][0]
                for resultat in socket.getaddrinfo(
                    cible,
                    None,
                    type=socket.SOCK_STREAM,
                )
            })
        except socket.gaierror as erreur:
            return "En panne", f"Résolution DNS impossible : {erreur}"
        if not adresses:
            return "En panne", "Aucune adresse IP retournée par la résolution DNS."
        return "Disponible", f"Résolution DNS réussie : {', '.join(adresses)}"

    contexte = ssl.create_default_context()
    try:
        with socket.create_connection((cible, 443), timeout=4) as connexion:
            with contexte.wrap_socket(connexion, server_hostname=cible) as tls:
                certificat = tls.getpeercert()
    except (OSError, ssl.SSLError) as erreur:
        return "En panne", f"Connexion TLS impossible : {erreur}"

    expiration = certificat.get("notAfter")
    if not expiration:
        return "Avertissement", "Le certificat ne fournit pas de date d’expiration."
    date_expiration = datetime.fromtimestamp(
        ssl.cert_time_to_seconds(expiration),
        tz=timezone.utc,
    )
    jours_restants = (date_expiration - datetime.now(timezone.utc)).days
    if jours_restants < 0:
        return "En panne", "Le certificat TLS est expiré."
    if jours_restants <= 30:
        return (
            "Avertissement",
            f"Le certificat TLS expire dans {jours_restants} jour(s).",
        )
    return (
        "Disponible",
        f"Certificat TLS valide jusqu’au {date_expiration:%Y-%m-%d} "
        f"({jours_restants} jour(s)).",
    )
