from datetime import datetime, timezone
from io import BytesIO

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill


FORMATS_DATE = ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S")


def analyser_date(valeur):
    if not valeur:
        return None
    for format_date in FORMATS_DATE:
        try:
            return datetime.strptime(valeur, format_date)
        except ValueError:
            continue
    try:
        date = datetime.fromisoformat(valeur.replace("Z", "+00:00"))
    except ValueError:
        return None
    if date.tzinfo is not None:
        return date.astimezone(timezone.utc).replace(tzinfo=None)
    return date


def calculer_indicateurs(evenements, verifications, date_debut, date_fin):
    pannes = 0
    retablissements = 0
    indisponibilite_secondes = 0.0
    reparations_secondes = []
    pannes_ouvertes = {}
    evenements_periode = []

    evenements_ordonnes = sorted(
        (
            (analyser_date(evenement["date_evenement"]), evenement)
            for evenement in evenements
        ),
        key=lambda element: element[0] or datetime.min,
    )
    for date_evenement, evenement in evenements_ordonnes:
        if date_evenement is None or date_evenement > date_fin:
            continue

        equipement = evenement["equipement_nom"]
        type_evenement = evenement["type_evenement"]

        if type_evenement == "Panne":
            pannes_ouvertes.setdefault(equipement, date_evenement)
            if date_debut <= date_evenement <= date_fin:
                pannes += 1
                evenements_periode.append(evenement)
        elif type_evenement == "Rétablissement":
            panne = pannes_ouvertes.pop(equipement, None)
            if panne is not None:
                duree = max(0.0, (date_evenement - panne).total_seconds())
                overlap_debut = max(panne, date_debut)
                overlap_fin = min(date_evenement, date_fin)
                if overlap_fin > overlap_debut:
                    indisponibilite_secondes += (
                        overlap_fin - overlap_debut
                    ).total_seconds()
                if date_debut <= date_evenement <= date_fin:
                    reparations_secondes.append(duree)
            if date_debut <= date_evenement <= date_fin:
                retablissements += 1
                evenements_periode.append(evenement)
        elif date_debut <= date_evenement <= date_fin:
            evenements_periode.append(evenement)

    for panne in pannes_ouvertes.values():
        overlap_debut = max(panne, date_debut)
        if date_fin > overlap_debut:
            indisponibilite_secondes += (date_fin - overlap_debut).total_seconds()

    controles_reels = []
    for verification in verifications:
        date_verification = analyser_date(verification["date_verification"])
        if (
            verification["mode"] == "REAL"
            and verification["resultat"] in {
                "Disponible",
                "Indisponible",
                "Réponse reçue",
                "Aucune réponse",
            }
            and date_verification is not None
            and date_debut <= date_verification <= date_fin
        ):
            controles_reels.append(verification)
    controles = len(controles_reels)
    disponibles = sum(
        verification["resultat"] in ("Disponible", "Réponse reçue")
        for verification in controles_reels
    )
    disponibilite = round(100.0 * disponibles / controles, 2) if controles else None
    temps_retablissement_moyen = (
        round(sum(reparations_secondes) / len(reparations_secondes) / 60, 1)
        if reparations_secondes
        else None
    )

    return {
        "total_pannes": pannes,
        "total_retablissements": retablissements,
        "disponibilite": disponibilite,
        "controles_reels": controles,
        "indisponibilite_minutes": round(indisponibilite_secondes / 60, 1),
        "temps_retablissement_moyen": temps_retablissement_moyen,
        "evenements": sorted(
            evenements_periode,
            key=lambda evenement: analyser_date(evenement["date_evenement"]),
            reverse=True,
        ),
    }


def creer_rapport_excel(donnees, periode, date_debut, date_fin):
    classeur = Workbook()
    synthese = classeur.active
    synthese.title = "Synthèse"
    synthese.append(["Indicateur", "Résultat"])
    synthese.append(["Période analysée (jours)", periode])
    synthese.append(["Début", date_debut.strftime("%Y-%m-%d %H:%M")])
    synthese.append(["Fin", date_fin.strftime("%Y-%m-%d %H:%M")])
    synthese.append(["Disponibilité observée (%)", donnees["disponibilite"]])
    synthese.append(["Contrôles réels", donnees["controles_reels"]])
    synthese.append(["Pannes", donnees["total_pannes"]])
    synthese.append(["Rétablissements", donnees["total_retablissements"]])
    synthese.append(["Indisponibilité cumulée (minutes)", donnees["indisponibilite_minutes"]])
    synthese.append(["MTTR (minutes)", donnees["temps_retablissement_moyen"]])
    synthese.append(["Incidents actuellement ouverts", donnees["incidents_ouverts"]])
    synthese.append(["Équipements enregistrés", donnees["total_equipements"]])

    evenements = classeur.create_sheet("Événements")
    evenements.append(
        ["Équipement", "Type d’événement", "Description", "Date"]
    )
    for evenement in donnees["evenements"]:
        evenements.append([
            evenement["equipement_nom"],
            evenement["type_evenement"],
            evenement["description"],
            evenement["date_evenement"],
        ])

    en_tete = PatternFill(fill_type="solid", fgColor="173B70")
    for feuille in (synthese, evenements):
        feuille.freeze_panes = "A2"
        for cellule in feuille[1]:
            cellule.fill = en_tete
            cellule.font = Font(color="FFFFFF", bold=True)
            cellule.alignment = Alignment(vertical="center")

    synthese.column_dimensions["A"].width = 38
    synthese.column_dimensions["B"].width = 28
    evenements.column_dimensions["A"].width = 28
    evenements.column_dimensions["B"].width = 24
    evenements.column_dimensions["C"].width = 70
    evenements.column_dimensions["D"].width = 24
    evenements.auto_filter.ref = evenements.dimensions

    for feuille in (synthese, evenements):
        for ligne in feuille.iter_rows(min_row=2):
            for cellule in ligne:
                if isinstance(cellule.value, str) and cellule.value.lstrip().startswith(
                    ("=", "+", "-", "@")
                ):
                    cellule.value = "'" + cellule.value

    synthese["B5"].number_format = '0.00"%"'
    sortie = BytesIO()
    classeur.save(sortie)
    sortie.seek(0)
    return sortie
