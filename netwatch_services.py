import ipaddress
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed


RESEAUX_PRIVES_AUTORISES = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
TAILLE_MAX_SCAN = 256


def valider_plage_privee(cidr):
    try:
        reseau = ipaddress.ip_network(cidr, strict=False)
    except ValueError as erreur:
        raise ValueError("Saisissez une plage IPv4 CIDR valide.") from erreur

    if not isinstance(reseau, ipaddress.IPv4Network):
        raise ValueError("La découverte est limitée aux réseaux IPv4 privés.")
    if not any(reseau.subnet_of(prive) for prive in RESEAUX_PRIVES_AUTORISES):
        raise ValueError("La découverte est autorisée uniquement sur les plages RFC1918.")
    if reseau.num_addresses > TAILLE_MAX_SCAN:
        raise ValueError(
            f"La plage dépasse la limite de {TAILLE_MAX_SCAN} adresses."
        )
    return reseau


def sonder_adresse(ip, timeout=1.5):
    if platform.system().lower() == "windows":
        commande = ["ping", "-n", "1", "-w", "1000", str(ip)]
    else:
        commande = ["ping", "-c", "1", "-W", "1", str(ip)]

    try:
        resultat = subprocess.run(
            commande,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return resultat.returncode == 0


def decouvrir_hotes(cidr, sonde=sonder_adresse):
    reseau = valider_plage_privee(cidr)
    adresses = list(reseau.hosts())
    detectes = []

    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(sonde, adresse): adresse for adresse in adresses}
        for future in as_completed(futures):
            if future.result():
                detectes.append(str(futures[future]))

    return sorted(detectes, key=ipaddress.ip_address)
