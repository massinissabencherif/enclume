"""Point d'entrée lancé par `ssh vps /srv/enclume/bin/enclume-orchestrateur` (aucun argument, tout sur l'entrée standard)."""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import shutil
import signal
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


class _DelaiDepasse(Exception):
    pass


def _avec_delai(secondes: int):
    """Délai global de réception (le client peut se bloquer sans fermer l'entrée)."""
    def expirer(*_):
        raise _DelaiDepasse()
    try:
        signal.signal(signal.SIGALRM, expirer)
        signal.alarm(secondes)
    except ValueError:
        pass  # hors du fil principal (tests)


def _copier_exactement(flux, destination: Path, taille: int) -> None:
    """Écrit l'archive sur disque en flux, sans la garder en mémoire."""
    reste = taille
    with destination.open("wb") as f:
        while reste > 0:
            bloc = flux.read(min(reste, 1 << 20))
            if not bloc:
                raise DemandeInvalide("archive incomplète")
            f.write(bloc)
            reste -= len(bloc)


def _envoyer(sortie, donnees: bytes) -> None:
    sortie.write(donnees)
    sortie.flush()


def lancer(mission: Mission, entree, sortie, base: Path = BASE, run=executer, attente=0.3) -> int:
    ident = nouvel_id()
    dossier = base / "missions" / ident
    dossier.mkdir(mode=0o700, parents=True)
    try:
        (dossier / "mission.json").write_text(mission.en_json(), encoding="utf-8")
        if mission.source_type == "archive":
            _copier_exactement(entree, dossier / "entree.tar", mission.taille_archive)
    except (DemandeInvalide, _DelaiDepasse, OSError) as exc:
        shutil.rmtree(dossier, ignore_errors=True)
        message = "délai de réception dépassé" if isinstance(exc, _DelaiDepasse) else str(exc)
        _envoyer(sortie, trame("erreur", message=f"demande refusée : {message}"))
        return 2
    finally:
        try:
            signal.alarm(0)
        except ValueError:
            pass
    lance = run(["sudo", "systemd-run", "--quiet", "--collect", f"--unit=enclume-{ident}",
                 f"--uid={os.getuid()}", f"--gid={os.getgid()}",
                 f"--property=RuntimeMaxSec={mission.duree_s + MARGE_S}",
                 "/usr/bin/python3", "-I", SUPERVISEUR, ident], text=True)
    if lance.returncode != 0:
        shutil.rmtree(dossier, ignore_errors=True)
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
    taille = archive.stat().st_size if archive.exists() else 0
    _envoyer(sortie, trame("fin", id=ident, code=resultat["code"], duree_s=resultat.get("duree_s"),
                           tronquee=resultat.get("tronquee", False), ignores=resultat.get("ignores", []),
                           sortie_tar=taille))
    if taille:
        with archive.open("rb") as f:
            shutil.copyfileobj(f, sortie, 1 << 20)
        sortie.flush()
    shutil.rmtree(dossier, ignore_errors=True)  # résultat livré : rien ne reste sur le VPS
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


def nettoyer(sortie, run=executer, base: Path = BASE) -> int:
    from .superviseur import purger_dossiers, purger_expires
    verrou = (base / "verrou").open("w")
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
        en_cours = False
    except BlockingIOError:
        en_cours = True
    try:
        if en_cours:
            purger_expires(run, time.time())  # une mission tourne : seuls les restes expirés partent
            message = "mission en cours : seuls les restes expirés sont supprimés"
        else:
            noms = run(["docker", "ps", "-aq", "--filter", "label=enclume.mission"], text=True).stdout.split()
            if noms:
                run(d.args_supprimer(*noms))
            message = f"{len(noms)} conteneur(s) supprimé(s)"
        dossiers = purger_dossiers(base, time.time())
    finally:
        verrou.close()
    _envoyer(sortie, trame("info", texte=f"{message} ; {dossiers} ancien(s) dossier(s) supprimé(s)"))
    _envoyer(sortie, trame("fin", id=None, code=0, duree_s=0, tronquee=False, ignores=[], sortie_tar=0))
    return 0


def main(entree=None, sortie=None) -> int:
    entree = entree or sys.stdin.buffer
    sortie = sortie or sys.stdout.buffer
    try:
        _avec_delai(120 + 2 * 200)  # en-tête + 200 Mo d'archive au pire ; annulé une fois reçu
        ligne = entree.readline(65536)
        if not ligne.endswith(b"\n"):
            raise DemandeInvalide("en-tête invalide (ligne JSON terminée par une fin de ligne)")
        action, objet = valider_demande(json.loads(ligne))
        if action != "lancer":
            try:
                signal.alarm(0)
            except ValueError:
                pass
        if action == "lancer":
            return lancer(objet, entree, sortie)
        if action == "etat":
            return etat(sortie)
        if action == "arreter":
            return arreter(objet, sortie)
        return nettoyer(sortie)
    except _DelaiDepasse:
        _envoyer(sortie, trame("erreur", message="demande refusée : délai de réception dépassé"))
        return 2
    except (DemandeInvalide, json.JSONDecodeError, UnicodeDecodeError) as exc:
        _envoyer(sortie, trame("erreur", message=f"demande refusée : {exc}"))
        return 2
    except BrokenPipeError:
        return 1
