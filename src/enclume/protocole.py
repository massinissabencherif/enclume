"""Protocole entre la commande `enclume` (Mac) et l'orchestrateur (VPS) : validation et trames.

Une demande = un en-tête JSON d'une ligne, suivi éventuellement de `taille_archive` octets d'archive tar.
Une réponse = des trames JSON d'une ligne ; la trame `fin` est suivie de `sortie_tar` octets d'archive tar.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass

VERSION = 1
ACTIONS = ("lancer", "etat", "arreter", "nettoyer")
IMAGES = ("python", "node", "calcul")
RESEAUX = ("aucun", "paquets")
ARCHIVE_MAX = 200 * 1024 * 1024
TITRE_MAX = 120
COMMANDE_MAX = 4000
DUREE = (1, 3600, 600)
CPUS = (0.5, 2.0, 1.0)
MEMOIRE = (256, 3072, 2048)
URL_GITHUB = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(\.git)?$")
ID_MISSION = re.compile(r"^[0-9]{8}-[0-9]{6}-[a-f0-9]{6}$")
_CHAMPS = {"version", "action", "titre", "source", "commande", "image", "reseau", "duree_s", "cpus",
           "memoire_mo", "id"}


class DemandeInvalide(ValueError):
    """La demande ne respecte pas le protocole."""


@dataclass(frozen=True)
class Mission:
    titre: str
    source_type: str  # "archive" | "github"
    url: str | None
    taille_archive: int
    commande: str
    image: str
    reseau: str
    duree_s: int
    cpus: float
    memoire_mo: int

    def en_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

    @classmethod
    def depuis_json(cls, texte: str) -> "Mission":
        donnees = json.loads(texte)
        return cls(**donnees)


def _nombre(valeur, bornes, nom, entier):
    mini, maxi, defaut = bornes
    if valeur is None:
        return defaut
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)):
        raise DemandeInvalide(f"{nom} doit être un nombre")
    if entier and not float(valeur).is_integer():
        raise DemandeInvalide(f"{nom} doit être entier")
    if not mini <= valeur <= maxi:
        raise DemandeInvalide(f"{nom} hors bornes ({mini} à {maxi})")
    return int(valeur) if entier else float(valeur)


def _texte(valeur, nom, maximum, obligatoire=True):
    if valeur is None and not obligatoire:
        return ""
    if not isinstance(valeur, str) or (obligatoire and not valeur.strip()):
        raise DemandeInvalide(f"{nom} manquant ou invalide")
    if len(valeur) > maximum or "\x00" in valeur:
        raise DemandeInvalide(f"{nom} trop long ou invalide")
    return valeur


def valider_url(url) -> str:
    if not isinstance(url, str) or not URL_GITHUB.fullmatch(url) \
            or any(seg in (".", "..") for seg in url.removesuffix(".git").split("/")[3:]):
        raise DemandeInvalide("URL refusée : seule https://github.com/<compte>/<dépôt> est acceptée")
    return url


def valider_demande(entete: dict) -> tuple[str, Mission | str | None]:
    """Valide un en-tête ; renvoie (action, Mission | id | None)."""
    if not isinstance(entete, dict):
        raise DemandeInvalide("en-tête invalide")
    inconnus = set(entete) - _CHAMPS
    if inconnus:
        raise DemandeInvalide(f"champ inconnu : {sorted(inconnus)[0]}")
    if entete.get("version") != VERSION:
        raise DemandeInvalide("version de protocole inconnue")
    action = entete.get("action")
    if action not in ACTIONS:
        raise DemandeInvalide("action inconnue")
    if action in ("etat", "nettoyer"):
        return action, None
    if action == "arreter":
        ident = entete.get("id")
        if not isinstance(ident, str) or not ID_MISSION.fullmatch(ident):
            raise DemandeInvalide("identifiant de mission invalide")
        return action, ident

    source = entete.get("source")
    if not isinstance(source, dict) or source.get("type") not in ("archive", "github"):
        raise DemandeInvalide("source invalide")
    if set(source) - {"type", "taille_archive", "url"}:
        raise DemandeInvalide("champ de source inconnu")
    reseau = entete.get("reseau", "aucun")
    if reseau not in RESEAUX:
        raise DemandeInvalide("réseau inconnu")
    image = entete.get("image", "python")
    if image not in IMAGES:
        raise DemandeInvalide("image inconnue")
    url, taille = None, 0
    if source["type"] == "github":
        url = valider_url(source.get("url"))
        if reseau != "paquets":
            raise DemandeInvalide("un dépôt GitHub exige le réseau « paquets »")
    else:
        taille = source.get("taille_archive")
        if isinstance(taille, bool) or not isinstance(taille, int) or not 0 < taille <= ARCHIVE_MAX:
            raise DemandeInvalide("taille d'archive invalide (200 Mo maximum)")
    mission = Mission(
        titre=_texte(entete.get("titre"), "titre", TITRE_MAX),
        source_type=source["type"],
        url=url,
        taille_archive=taille,
        commande=_texte(entete.get("commande"), "commande", COMMANDE_MAX),
        image=image,
        reseau=reseau,
        duree_s=_nombre(entete.get("duree_s"), DUREE, "duree_s", True),
        cpus=_nombre(entete.get("cpus"), CPUS, "cpus", False),
        memoire_mo=_nombre(entete.get("memoire_mo"), MEMOIRE, "memoire_mo", True),
    )
    return action, mission


def trame(type_: str, **champs) -> bytes:
    return (json.dumps({"type": type_, **champs}, ensure_ascii=False) + "\n").encode("utf-8")
