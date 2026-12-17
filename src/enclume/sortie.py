"""Filtrage d'une archive tar produite par du code étranger : seuls fichiers ordinaires et dossiers passent."""

from __future__ import annotations

import io
import tarfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

OCTETS_MAX = 50 * 1024 * 1024
ENTREES_MAX = 2000


@dataclass
class BilanFiltrage:
    fichiers: int = 0
    octets: int = 0
    ignores: list[str] = field(default_factory=list)


def _chemin_sur(nom: str) -> str | None:
    chemin = PurePosixPath(nom)
    if chemin.is_absolute() or ".." in chemin.parts or not chemin.parts:
        return None
    return chemin.as_posix()


def filtrer_tar(source, destination, octets_max: int = OCTETS_MAX,
                entrees_max: int = ENTREES_MAX) -> BilanFiltrage:
    """Lit un tar (flux) et écrit un tar propre (flux). Ne suit jamais un lien, ne crée jamais de fichier."""
    bilan = BilanFiltrage()
    with tarfile.open(fileobj=source, mode="r|*") as entree, \
            tarfile.open(fileobj=destination, mode="w|") as sortie:
        for membre in entree:
            if bilan.fichiers >= entrees_max:
                bilan.ignores.append(f"{membre.name} (trop d'entrées)")
                continue
            nom = _chemin_sur(membre.name)
            if nom is None:
                bilan.ignores.append(f"{membre.name} (chemin refusé)")
                continue
            if membre.isdir():
                propre = tarfile.TarInfo(nom)
                propre.type, propre.mode = tarfile.DIRTYPE, 0o755
                sortie.addfile(propre)
                bilan.fichiers += 1
                continue
            if not membre.isreg():
                bilan.ignores.append(f"{membre.name} (type refusé)")
                continue
            if bilan.octets + membre.size > octets_max:
                bilan.ignores.append(f"{membre.name} (plafond de taille)")
                continue
            donnees = entree.extractfile(membre)
            contenu = donnees.read(membre.size) if donnees else b""
            propre = tarfile.TarInfo(nom)
            propre.size, propre.mode = len(contenu), 0o644
            sortie.addfile(propre, io.BytesIO(contenu))
            bilan.fichiers += 1
            bilan.octets += len(contenu)
    return bilan
