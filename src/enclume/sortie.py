"""Filtrage d'une archive tar produite par du code étranger : seuls fichiers ordinaires et dossiers passent."""

from __future__ import annotations

import tarfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

OCTETS_MAX = 50 * 1024 * 1024
ENTREES_MAX = 2000
LUS_MAX = 128 * 1024 * 1024
TAILLE_BLOC = 64 * 1024
IGNORES_MAX = 50


class LimiteLecture(RuntimeError):
    """Le plafond d'octets bruts lus dans l'archive a ete atteint."""


class LecteurBorne:
    def __init__(self, source, maximum: int):
        self.source = source
        self.maximum = maximum
        self.lus = 0

    def read(self, taille: int = -1) -> bytes:
        reste = self.maximum - self.lus
        if reste <= 0:
            raise LimiteLecture("plafond de lecture brute atteint")
        if taille < 0 or taille > reste:
            taille = reste
        bloc = self.source.read(taille)
        self.lus += len(bloc)
        return bloc


class LecteurParBlocs:
    def __init__(self, source):
        self.source = source

    def read(self, taille: int = -1) -> bytes:
        if taille < 0 or taille > TAILLE_BLOC:
            taille = TAILLE_BLOC
        return self.source.read(taille)


@dataclass
class BilanFiltrage:
    fichiers: int = 0
    octets: int = 0
    ignores: list[str] = field(default_factory=list)
    interrompu: bool = False


def _chemin_sur(nom: str) -> str | None:
    chemin = PurePosixPath(nom)
    if chemin.is_absolute() or ".." in chemin.parts or not chemin.parts:
        return None
    return chemin.as_posix()


def filtrer_tar(source, destination, octets_max: int = OCTETS_MAX,
                entrees_max: int = ENTREES_MAX, lus_max: int = LUS_MAX) -> BilanFiltrage:
    """Lit un tar (flux) et écrit un tar propre (flux). Ne suit jamais un lien, ne crée jamais de fichier."""
    bilan = BilanFiltrage()
    ignores_supplementaires = 0

    def ignorer(message: str) -> None:
        nonlocal ignores_supplementaires
        if len(bilan.ignores) < IGNORES_MAX:
            bilan.ignores.append(message)
        else:
            ignores_supplementaires += 1

    lecteur = LecteurBorne(source, lus_max)
    with tarfile.open(fileobj=destination, mode="w|") as sortie:
        try:
            with tarfile.open(fileobj=lecteur, mode="r|") as entree:
                for numero, membre in enumerate(entree, start=1):
                    if numero > 2 * entrees_max:
                        ignorer(f"{membre.name} (plafond de parcours)")
                        bilan.interrompu = True
                        break
                    if bilan.fichiers >= entrees_max:
                        ignorer(f"{membre.name} (trop d'entrées)")
                        continue
                    nom = _chemin_sur(membre.name)
                    if nom is None:
                        ignorer(f"{membre.name} (chemin refusé)")
                        continue
                    if membre.isdir():
                        propre = tarfile.TarInfo(nom)
                        propre.type, propre.mode = tarfile.DIRTYPE, 0o755
                        sortie.addfile(propre)
                        bilan.fichiers += 1
                        continue
                    if not membre.isreg():
                        ignorer(f"{membre.name} (type refusé)")
                        continue
                    if bilan.octets + membre.size > octets_max:
                        ignorer(f"{membre.name} (plafond de taille)")
                        continue
                    donnees = entree.extractfile(membre)
                    if donnees is None:
                        ignorer(f"{membre.name} (contenu illisible)")
                        continue
                    propre = tarfile.TarInfo(nom)
                    propre.size, propre.mode = membre.size, 0o644
                    sortie.addfile(propre, LecteurParBlocs(donnees))
                    bilan.fichiers += 1
                    bilan.octets += membre.size
        except LimiteLecture:
            bilan.interrompu = True
            ignorer("archive interrompue (plafond de lecture brute)")
        except tarfile.TarError:
            # Une entree non compressee invalide ou tronquee est simplement refusee.
            pass
    if ignores_supplementaires:
        bilan.ignores.append(f"… et {ignores_supplementaires} autres")
    return bilan
