"""Bibliothèque de l'Enclume : exécuter une mission composée de plusieurs dépôts, archive construite ici."""

from __future__ import annotations

import io
import re
import subprocess
import tarfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath

from .cli import configuration, dossier_labo, executer, journaliser
from .protocole import ARCHIVE_MAX, VERSION, DemandeInvalide

_CIBLE = re.compile(r"^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$")
_REF = re.compile(r"^[A-Za-z0-9_./~^-]{1,100}$")


@dataclass(frozen=True)
class Source:
    depot: Path
    ref: str = "HEAD"
    cible: str = "."  # sous-dossier de /travail/source
    chemin: str = "."  # seul ce sous-dossier du dépôt est envoyé (ex. l'épreuve d'une cartouche, jamais sa référence)


@dataclass(frozen=True)
class Resultat:
    code: int | None  # code de la commande ; None si la mission n'a pas pu s'exécuter
    ident: str | None
    dossier: Path | None  # fichiers rapatriés de /travail/sortie
    sortie: str
    erreur: str | None  # renseignée = échec d'infrastructure ou demande refusée (à rejouer ou corriger)

    @property
    def infrastructure_en_echec(self) -> bool:
        return self.erreur is not None


def _valider_source(source: Source) -> None:
    if not _REF.fullmatch(source.ref) or source.ref.startswith("-") or ".." in source.ref:
        raise DemandeInvalide(f"référence git invalide : {source.ref!r}")
    for nom, valeur in (("cible", source.cible), ("chemin", source.chemin)):
        if valeur != "." and (not _CIBLE.fullmatch(valeur)
                              or any(p in (".", "..") for p in PurePosixPath(valeur).parts)):
            raise DemandeInvalide(f"{nom} invalide : {valeur!r}")


def _racine(depot: Path) -> Path:
    res = subprocess.run(["git", "-C", str(depot), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise DemandeInvalide(f"{depot} n'est pas un dépôt git")
    return Path(res.stdout.strip())


PROPRIETAIRE = "massinissabencherif"


def origine_publique(depot: Path, nom: str, proprietaire: str = PROPRIETAIRE) -> bool:
    """Vrai si l'origine du dépôt est bien le dépôt public du labo de ce nom sur GitHub."""
    res = subprocess.run(["git", "-C", str(depot), "remote", "get-url", "origin"],
                         capture_output=True, text=True, check=False)
    url = res.stdout.strip()
    attendues = {f"git@github.com:{proprietaire}/{nom}.git", f"git@github.com:{proprietaire}/{nom}",
                 f"https://github.com/{proprietaire}/{nom}.git", f"https://github.com/{proprietaire}/{nom}"}
    return res.returncode == 0 and url in attendues


def construire_archive(sources: list[Source]) -> tuple[list[str], bytes]:
    """Assemble le `git archive` de chaque source sous sa cible ; renvoie (noms des dépôts, archive)."""
    if not sources:
        raise DemandeInvalide("aucune source")
    noms, tampon, total = [], io.BytesIO(), 0
    with tarfile.open(fileobj=tampon, mode="w") as sortie:
        for source in sources:
            _valider_source(source)
            racine = _racine(source.depot)
            noms.append(racine.name)
            prefixe = "" if source.cible == "." else source.cible.rstrip("/") + "/"
            arbre = source.ref if source.chemin == "." else f"{source.ref}:{source.chemin}"
            res = subprocess.run(["git", "-C", str(racine), "archive", "--format=tar",
                                  f"--prefix={prefixe}", arbre, "--"], capture_output=True, check=False)
            if res.returncode != 0:
                raise DemandeInvalide(f"git archive a échoué pour {racine.name}@{source.ref}")
            total += len(res.stdout)
            if total > ARCHIVE_MAX:
                raise DemandeInvalide("archive trop grosse (200 Mo maximum)")
            with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:") as entree:
                for membre in entree:
                    sortie.addfile(membre, entree.extractfile(membre) if membre.isreg() else None)
    return noms, tampon.getvalue()


def lancer(sources: list[Source], commande: str, image: str = "python", reseau: str = "aucun",
           duree_s: int = 600, memoire_mo: int = 2048, cpus: float = 1.0, titre: str | None = None,
           labo: Path | None = None, sortie=None) -> Resultat:
    """Exécute une mission dans l'Enclume. Réseau « paquets » seulement si toutes les sources sont publiques."""
    labo = labo or dossier_labo()
    cfg = configuration(labo)
    noms, archive = construire_archive(sources)
    if reseau == "paquets":
        prives = [n for n in noms if n not in cfg["depots_publics"]]
        if prives:
            raise DemandeInvalide(f"réseau refusé : {', '.join(prives)} hors des dépôts publics du labo")
        sans_origine = [s.depot.name for s, n in zip(sources, noms) if not origine_publique(_racine(s.depot), n)]
        if sans_origine:
            raise DemandeInvalide(f"réseau refusé : l'origine de {', '.join(sans_origine)} n'est pas le dépôt "
                                  f"public du labo sur GitHub")
    titre = (titre or f"{'+'.join(noms)} : {commande}")[:120]
    entete = {"version": VERSION, "action": "lancer", "titre": titre,
              "source": {"type": "archive", "taille_archive": len(archive)}, "commande": commande,
              "image": image, "reseau": reseau, "duree_s": duree_s, "cpus": cpus, "memoire_mo": memoire_mo}
    ident_local = datetime.now().strftime("%Y%m%d-%H%M%S%f")
    journaliser(labo, ident_local, f"Claude → Enclume : {titre}", reseau)
    resultat = executer(cfg["hote"], entete, archive, labo, sortie)
    fin = "succès" if resultat.code == 0 else "échec"
    journaliser(labo, ident_local, f"Fin : {titre} ({fin})", reseau)
    return resultat
