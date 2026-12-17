"""Cycle de vie d'une mission sur le VPS, exécuté dans une unité systemd transitoire (survit à une coupure SSH)."""

from __future__ import annotations

import fcntl
import json
import shutil
import signal
import subprocess
import threading
import sys
import time
from collections.abc import Callable
from pathlib import Path

from . import docker as d
from .protocole import Mission
from .sortie import filtrer_tar

BASE = Path("/var/lib/enclume")
SORTIE_MAX = 10 * 1024 * 1024
PARE_FEU = ["sudo", "/usr/local/sbin/enclume-pare-feu", "--verifier"]
CODE_DUREE = 124
CONSERVATION_S = 3600
DELAI_EXTRACTION_S = 30

Executer = Callable[..., subprocess.CompletedProcess]


def executer(args: list[str], **options) -> subprocess.CompletedProcess:
    options.setdefault("capture_output", True)
    options.setdefault("timeout", 60)
    return subprocess.run(args, check=False, **options)


class EchecMission(RuntimeError):
    pass


def purger_dossiers(base: Path, maintenant: float, sauf: str | None = None) -> int:
    """Supprime les dossiers de mission de plus d'une heure (hors mission courante)."""
    supprimes = 0
    for dossier in (base / "missions").glob("*"):
        try:
            if dossier.name != sauf and dossier.is_dir() and not dossier.is_symlink() \
                    and maintenant - dossier.stat().st_mtime > CONSERVATION_S:
                shutil.rmtree(dossier)
                supprimes += 1
        except OSError:
            continue
    return supprimes


def purger_expires(run: Executer, maintenant: float) -> None:
    """Supprime les conteneurs dont l'étiquette `enclume.expire` est dépassée."""
    res = run(["docker", "ps", "-a", "--filter", "label=enclume.mission",
               "--format", "{{.Names}} {{.Label \"enclume.expire\"}}"], text=True)
    expires = []
    for ligne in (res.stdout or "").splitlines():
        nom, _, expire = ligne.partition(" ")
        if expire.isdigit() and int(expire) < maintenant:
            expires.append(nom)
    if expires:
        run(d.args_supprimer(*expires))


def _attendre_relais(run: Executer, ident: str, limite: float) -> str:
    while time.monotonic() < limite:
        journaux = run(["docker", "logs", d.nom_relais(ident)], text=True)
        if "Accepting HTTP Socket connections" in (journaux.stdout or "") + (journaux.stderr or ""):
            ip = run(d.args_ip_relais(ident), text=True).stdout.strip()
            if ip:
                return ip
        time.sleep(0.5)
    raise EchecMission("le relais réseau n'a pas démarré à temps")


def _verifier_gvisor(run: Executer, nom: str) -> None:
    res = run(["docker", "inspect", "--format", "{{.HostConfig.Runtime}}", nom], text=True)
    if res.returncode != 0 or (res.stdout or "").strip() != "runsc":
        raise EchecMission(f"{nom} ne tourne pas sous gVisor : refus")


def _verifier(res: subprocess.CompletedProcess, etape: str) -> None:
    if res.returncode != 0:
        detail = res.stderr.decode("utf-8", "replace") if isinstance(res.stderr, bytes) else (res.stderr or "")
        raise EchecMission(f"{etape} : {detail.strip()[:300]}")


def _executer_commande(ident: str, commande: str, journal: Path, limite: float,
                       popen=subprocess.Popen, run: Executer = executer) -> tuple[int, bool]:
    """Exécute la commande ; sortie tronquée à 10 Mo dans `journal`. Renvoie (code, tronquée)."""
    ecrits, tronquee = 0, False
    with journal.open("ab") as fichier:
        proc = popen(d.args_executer(ident, commande), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        import selectors
        selecteur = selectors.DefaultSelector()
        selecteur.register(proc.stdout, selectors.EVENT_READ)
        while True:
            reste = limite - time.monotonic()
            if reste <= 0:
                run(["docker", "kill", d.nom_mission(ident)])
                proc.kill()
                proc.wait()
                return CODE_DUREE, tronquee
            if selecteur.select(timeout=min(reste, 1.0)):
                bloc = proc.stdout.read1(65536)
                if not bloc:
                    break
                garde = bloc[: max(0, SORTIE_MAX - ecrits)]
                if garde:
                    fichier.write(garde)
                    fichier.flush()
                    ecrits += len(garde)
                if len(garde) < len(bloc):
                    tronquee = True
        try:
            # La sortie peut être fermée alors que le processus continue : la durée reste la limite.
            return proc.wait(timeout=max(0.1, limite - time.monotonic())), tronquee
        except subprocess.TimeoutExpired:
            run(["docker", "kill", d.nom_mission(ident)])
            proc.kill()
            proc.wait()
            return CODE_DUREE, tronquee


def _extraire_sortie(ident: str, destination: Path, popen=subprocess.Popen) -> list[str]:
    """Extrait /travail/sortie en flux, filtré ; aucune sortie (dossier absent) n'est pas une erreur."""
    import tarfile
    proc = popen(d.args_extraire_sortie(ident), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    minuteur = threading.Timer(DELAI_EXTRACTION_S, proc.kill)
    minuteur.start()
    try:
        with destination.open("wb") as propre:
            return filtrer_tar(proc.stdout, propre).ignores
    except (tarfile.TarError, OSError, ValueError):
        destination.unlink(missing_ok=True)
        return ["sortie illisible ou extraction trop longue : rien rapatrié"]
    finally:
        minuteur.cancel()
        proc.kill()
        proc.wait()


def superviser(ident: str, base: Path = BASE, run: Executer = executer, popen=subprocess.Popen) -> dict:
    dossier = base / "missions" / ident
    mission = Mission.depuis_json((dossier / "mission.json").read_text(encoding="utf-8"))
    journal = dossier / "sortie.log"
    journal.touch()
    debut = time.monotonic()
    limite = debut + mission.duree_s
    expire = int(time.time()) + mission.duree_s + 300
    resultat = {"id": ident, "code": None, "tronquee": False, "erreur": None, "ignores": []}
    verrou = (base / "verrou").open("w")
    try:
        try:
            fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise EchecMission("une autre mission est en cours (une seule à la fois)")
        purger_expires(run, time.time())
        purger_dossiers(base, time.time(), sauf=ident)
        ip_relais = None
        if mission.reseau == "paquets":
            _verifier(run(PARE_FEU), "règles de pare-feu de l'Enclume absentes, mission refusée")
            _verifier(run(d.args_relais_creer(ident, expire)), "création du relais")
            _verifier_gvisor(run, d.nom_relais(ident))
            _verifier(run(d.args_relais_brancher(ident)), "branchement du relais")
            _verifier(run(d.args_demarrer(d.nom_relais(ident))), "démarrage du relais")
            ip_relais = _attendre_relais(run, ident, time.monotonic() + 20)
        _verifier(run(d.args_mission_creer(ident, expire, mission, ip_relais)), "création de la mission")
        _verifier_gvisor(run, d.nom_mission(ident))
        _verifier(run(d.args_demarrer(d.nom_mission(ident))), "démarrage de la mission")
        if mission.source_type == "archive":
            with (dossier / "entree.tar").open("rb") as archive:
                _verifier(run(d.args_entree_archive(ident), stdin=archive,
                              timeout=max(5, limite - time.monotonic())), "copie de la source")
        else:
            _verifier(run(d.args_entree_github(ident, mission.url),
                          timeout=max(5, limite - time.monotonic())), "clonage du dépôt")
        code, tronquee = _executer_commande(ident, mission.commande, journal, limite, popen, run)
        resultat.update(code=code, tronquee=tronquee)
        if code != CODE_DUREE:
            run(d.args_supprimer(d.nom_relais(ident)))  # plus besoin de réseau pour extraire
            resultat["ignores"] = _extraire_sortie(ident, dossier / "resultat.tar", popen)
    except subprocess.TimeoutExpired:
        resultat["code"] = CODE_DUREE  # durée atteinte pendant la copie ou le clonage
    except EchecMission as exc:
        resultat["erreur"] = str(exc)
    except SystemExit:
        resultat["erreur"] = "mission interrompue (arrêt demandé ou durée maximale atteinte)"
    except Exception as exc:  # toute surprise doit quand même nettoyer et être rapportée
        resultat["erreur"] = f"erreur interne : {type(exc).__name__}"
    finally:
        try:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)  # un second signal ne doit pas couper le nettoyage
        except ValueError:
            pass  # hors du fil principal (tests)
        run(d.args_supprimer(d.nom_mission(ident), d.nom_relais(ident)))
        verrou.close()  # libéré avant de publier le résultat : la mission suivante peut enchaîner
        resultat["duree_s"] = round(time.monotonic() - debut, 1)
        temporaire = dossier / "resultat.json.tmp"
        temporaire.write_text(json.dumps(resultat, ensure_ascii=False), encoding="utf-8")
        temporaire.replace(dossier / "resultat.json")
        (dossier / "entree.tar").unlink(missing_ok=True)
    return resultat


def main() -> int:
    if len(sys.argv) != 2:
        print("usage : enclume-superviseur <id>", file=sys.stderr)
        return 2
    from .protocole import ID_MISSION
    if not ID_MISSION.fullmatch(sys.argv[1]):
        return 2

    def interrompre(*_):
        raise SystemExit(143)  # arrêt demandé ou durée systemd atteinte : le `finally` nettoie

    signal.signal(signal.SIGTERM, interrompre)
    superviser(sys.argv[1])
    return 0
