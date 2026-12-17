"""Point d'entrée lancé par `ssh vps /srv/enclume/bin/enclume-orchestrateur` (aucun argument, tout sur l'entrée standard)."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

from . import docker as d
from .protocole import DemandeInvalide, Mission, trame, valider_demande
from .superviseur import BASE, PARE_FEU, executer

SUPERVISEUR = "/srv/enclume/bin/enclume-superviseur"
MARGE_S = 300


def nouvel_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(3)


def _lire_exactement(flux, taille: int) -> bytes:
    morceaux, reste = [], taille
    while reste > 0:
        bloc = flux.read(min(reste, 1 << 20))
        if not bloc:
            raise DemandeInvalide("archive incomplète")
        morceaux.append(bloc)
        reste -= len(bloc)
    return b"".join(morceaux)


def _envoyer(sortie, donnees: bytes) -> None:
    sortie.write(donnees)
    sortie.flush()


def lancer(mission: Mission, entree, sortie, base: Path = BASE, run=executer, attente=0.3) -> int:
    ident = nouvel_id()
    dossier = base / "missions" / ident
    dossier.mkdir(mode=0o700, parents=True)
    (dossier / "mission.json").write_text(mission.en_json(), encoding="utf-8")
    if mission.source_type == "archive":
        (dossier / "entree.tar").write_bytes(_lire_exactement(entree, mission.taille_archive))
    lance = run(["sudo", "systemd-run", "--quiet", "--collect", f"--unit=enclume-{ident}",
                 f"--uid={os.getuid()}", f"--gid={os.getgid()}",
                 f"--property=RuntimeMaxSec={mission.duree_s + MARGE_S}",
                 "/usr/bin/python3", "-I", SUPERVISEUR, ident], text=True)
    if lance.returncode != 0:
        _envoyer(sortie, trame("erreur", message="impossible de lancer le superviseur"))
        return 1
    _envoyer(sortie, trame("info", texte=f"mission {ident} lancée"))
    journal, resultat_json, position = dossier / "sortie.log", dossier / "resultat.json", 0
    limite = time.monotonic() + mission.duree_s + MARGE_S
    while True:
        fini = resultat_json.exists()
        if journal.exists():
            with journal.open("rb") as f:
                f.seek(position)
                while bloc := f.read(16384):
                    position += len(bloc)
                    _envoyer(sortie, trame("sortie", texte=bloc.decode("utf-8", "replace")))
        if fini:
            break
        if time.monotonic() > limite:
            _envoyer(sortie, trame("erreur", message="délai dépassé sans résultat"))
            return 1
        time.sleep(attente)
    resultat = json.loads(resultat_json.read_text(encoding="utf-8"))
    if resultat.get("erreur"):
        _envoyer(sortie, trame("erreur", message=resultat["erreur"], id=ident))
        return 1
    archive = dossier / "resultat.tar"
    contenu = archive.read_bytes() if archive.exists() else b""
    _envoyer(sortie, trame("fin", id=ident, code=resultat["code"], duree_s=resultat.get("duree_s"),
                           tronquee=resultat.get("tronquee", False), ignores=resultat.get("ignores", []),
                           sortie_tar=len(contenu)))
    _envoyer(sortie, contenu)
    return 0


def etat(sortie, run=executer) -> int:
    lignes = []
    conteneurs = run(["docker", "ps", "-a", "--filter", "label=enclume.mission",
                      "--format", "{{.Names}} {{.Status}}"], text=True).stdout.strip()
    lignes.append("Missions et restes : " + (conteneurs or "aucun"))
    lignes.append("gVisor : " + ("présent" if run(["runsc", "--version"]).returncode == 0 else "ABSENT"))
    lignes.append("Pare-feu de l'Enclume : " + ("en place" if run(PARE_FEU).returncode == 0 else "ABSENT"))
    lignes.append(run(["df", "-h", "/"], text=True).stdout.strip())
    lignes.append(run(["free", "-h"], text=True).stdout.strip())
    echecs = run(["systemctl", "--failed", "--no-legend", "--plain"], text=True).stdout.strip()
    lignes.append("Unités en échec : " + (echecs or "aucune"))
    _envoyer(sortie, trame("info", texte="\n".join(lignes)))
    _envoyer(sortie, trame("fin", id=None, code=0, duree_s=0, tronquee=False, ignores=[], sortie_tar=0))
    return 0


def arreter(ident: str, sortie, run=executer) -> int:
    run(["sudo", "systemctl", "stop", f"enclume-{ident}"])
    run(d.args_supprimer(d.nom_mission(ident), d.nom_relais(ident)))
    _envoyer(sortie, trame("info", texte=f"mission {ident} arrêtée"))
    _envoyer(sortie, trame("fin", id=ident, code=0, duree_s=0, tronquee=False, ignores=[], sortie_tar=0))
    return 0


def nettoyer(sortie, run=executer) -> int:
    noms = run(["docker", "ps", "-aq", "--filter", "label=enclume.mission"], text=True).stdout.split()
    if noms:
        run(d.args_supprimer(*noms))
    _envoyer(sortie, trame("info", texte=f"{len(noms)} conteneur(s) supprimé(s)"))
    _envoyer(sortie, trame("fin", id=None, code=0, duree_s=0, tronquee=False, ignores=[], sortie_tar=0))
    return 0


def main(entree=None, sortie=None) -> int:
    entree = entree or sys.stdin.buffer
    sortie = sortie or sys.stdout.buffer
    try:
        ligne = entree.readline(65536)
        action, objet = valider_demande(json.loads(ligne))
        if action == "lancer":
            return lancer(objet, entree, sortie)
        if action == "etat":
            return etat(sortie)
        if action == "arreter":
            return arreter(objet, sortie)
        return nettoyer(sortie)
    except (DemandeInvalide, json.JSONDecodeError, UnicodeDecodeError) as exc:
        _envoyer(sortie, trame("erreur", message=f"demande refusée : {exc}"))
        return 2
    except BrokenPipeError:
        return 1
