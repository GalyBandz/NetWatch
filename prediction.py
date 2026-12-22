from datetime import datetime, timedelta, timezone


JOURS_APPRENTISSAGE_MIN = 7
ECHANTILLONS_MIN = 8
SEUILS_METRIQUES = {
    "cpu_percent": 95.0,
    "memory_percent": 95.0,
    "disk_percent": 95.0,
}


def _analyser_horodatage(valeur):
    try:
        horodatage = datetime.fromisoformat(valeur.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    if horodatage.tzinfo is None:
        return None
    return horodatage.astimezone(timezone.utc)


def prevoir_saturation(echantillons, maintenant=None):
    maintenant = maintenant or datetime.now(timezone.utc)
    if maintenant.tzinfo is None:
        raise ValueError("La date de référence doit inclure son fuseau horaire.")
    maintenant = maintenant.astimezone(timezone.utc)
    debut = maintenant - timedelta(days=JOURS_APPRENTISSAGE_MIN)
    resultats = []

    for metrique, seuil in SEUILS_METRIQUES.items():
        points = []
        for echantillon in echantillons:
            date = _analyser_horodatage(echantillon.get("collecte_le"))
            valeur = echantillon.get(metrique)
            if (
                date is None
                or not debut <= date <= maintenant
                or isinstance(valeur, bool)
                or not isinstance(valeur, (int, float))
                or not 0 <= float(valeur) <= 100
            ):
                continue
            points.append((date, float(valeur)))

        if len(points) < ECHANTILLONS_MIN:
            continue
        points.sort(key=lambda point: point[0])
        duree = points[-1][0] - points[0][0]
        if (
            duree < timedelta(days=JOURS_APPRENTISSAGE_MIN)
            or maintenant - points[-1][0] > timedelta(hours=24)
        ):
            continue

        origine = points[0][0]
        x_values = [(date - origine).total_seconds() / 3600 for date, _ in points]
        y_values = [valeur for _, valeur in points]
        moyenne_x = sum(x_values) / len(x_values)
        moyenne_y = sum(y_values) / len(y_values)
        variance_x = sum((x - moyenne_x) ** 2 for x in x_values)
        if variance_x == 0:
            continue
        pente = sum(
            (x - moyenne_x) * (y - moyenne_y)
            for x, y in zip(x_values, y_values)
        ) / variance_x
        if pente <= 0:
            continue

        origine_fit = moyenne_y - pente * moyenne_x
        residuelle = sum(
            (y - (origine_fit + pente * x)) ** 2
            for x, y in zip(x_values, y_values)
        )
        totale = sum((y - moyenne_y) ** 2 for y in y_values)
        qualite = 1.0 if totale == 0 and residuelle == 0 else (
            1.0 - residuelle / totale if totale else 0.0
        )
        if qualite < 0.5:
            continue

        actuelle = y_values[-1]
        heures_restantes = max(0.0, (seuil - actuelle) / pente)
        date_prevue = points[-1][0] + timedelta(hours=heures_restantes)
        if date_prevue <= maintenant + timedelta(days=30):
            resultats.append({
                "metrique": metrique,
                "seuil": seuil,
                "valeur_actuelle": actuelle,
                "pente_points_par_heure": round(pente, 4),
                "qualite_tendance": round(qualite, 3),
                "heures_estimees": round(heures_restantes, 1),
                "date_prevue": date_prevue,
            })

    return resultats
