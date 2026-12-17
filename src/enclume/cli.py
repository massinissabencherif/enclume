"""Commande `enclume` (Mac) : envoie une mission à l'orchestrateur du VPS par SSH et rapporte le résultat."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from datetime import datetime
from pathlib import Path

from .protocole import ARCHIVE_MAX, ID_MISSION, VERSION, DemandeInvalide, valider_url

DEPOTS_PUBLICS = ("veille-ia", "livre", "hub-mcp", "labo-moniteur", "enclume", "banc", "calculateur")
ORCHESTRATEUR = "/srv/enclume/bin/enclume-orchestrateur"
SORTIE_TAR_MAX = 64 * 1024 * 1024
EXTRACTION_OCTETS_MAX = 50 * 1024 * 1024
EXTRACTION_ENTREES_MAX = 2000
TAILLE_BLOC = 64 * 1024


def dossier_labo() -> Path:
    env = os.environ.get("LABO_IA_DIR")
    return Path(env).expanduser() if env else Path.home() / ".labo-ia"


def configuration(labo: Path) -> dict:
    try:
        with (labo / "config.toml").open("rb") as f:
            section = tomllib.load(f).get("enclume", {})
    except (OSError, tomllib.TOMLDecodeError):
        section = {}
    publics = section.get("depots_publics", list(DEPOTS_PUBLICS))
    hote = section.get("hote", "vps")
    if not isinstance(publics, list) or not all(isinstance(p, str) for p in publics):
        publics = list(DEPOTS_PUBLICS)
    if not isinstance(hote, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", hote):
        hote = "vps"
    return {"depots_publics": publics, "hote": hote}


def _duree(texte: str) -> int:
    m = re.fullmatch(r"(\d+)([smh]?)", texte.strip())
    if not m:
        raise DemandeInvalide("durée invalide (ex. 90s, 10m, 1h)")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]


def _memoire(texte: str) -> int:
    m = re.fullmatch(r"(\d+)([mg]?)", texte.strip().lower())
    if not m:
        raise DemandeInvalide("mémoire invalide (ex. 512m, 2g)")
    return int(m.group(1)) * (1024 if m.group(2) == "g" else 1)


def archive_git(chemin: Path, ref: str) -> tuple[str, bytes]:
    racine = subprocess.run(["git", "-C", str(chemin), "rev-parse", "--show-toplevel"],
                            capture_output=True, text=True, check=False)
    if racine.returncode != 0:
        raise DemandeInvalide(f"{chemin} n'est pas un dépôt git")
    if ref.startswith("-"):
        raise DemandeInvalide("référence git invalide")
    archive = subprocess.run(["git", "-C", racine.stdout.strip(), "archive", "--format=tar", ref, "--"],
                             capture_output=True, check=False)
    if archive.returncode != 0:
        raise DemandeInvalide(f"git archive a échoué : {archive.stderr.decode(errors='replace').strip()}")
    if len(archive.stdout) > ARCHIVE_MAX:
        raise DemandeInvalide("archive trop grosse (200 Mo maximum)")
    return Path(racine.stdout.strip()).name, archive.stdout


def journaliser(labo: Path, ident_local: str, resume: str, reseau: str) -> None:
    try:
        dossier = labo / "journal"
        dossier.mkdir(parents=True, exist_ok=True)
        ligne = {"v": 1, "ts": datetime.now().astimezone().isoformat(timespec="seconds"), "agent": "enclume",
                 "session": f"enclume-{ident_local}", "projet": None, "type": "delegation", "resume": resume,
                 "detail": f"mode {reseau}, chantier enclume", "statut": None}
        with (dossier / f"{datetime.now().date().isoformat()}.jsonl").open("a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError:
        pass


def extraire(contenu: bytes, destination: Path) -> int:
    import io
    destination.mkdir(parents=True, exist_ok=True)
    racine = destination.resolve()
    fichiers = 0
    octets = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(contenu), mode="r|") as archive:
            for numero, membre in enumerate(archive, start=1):
                if numero > EXTRACTION_ENTREES_MAX:
                    break
                if not (membre.isdir() or membre.isreg()):
                    continue
                cible = (racine / membre.name).resolve()
                if cible == racine or not cible.is_relative_to(racine):
                    continue
                if membre.isdir():
                    cible.mkdir(parents=True, exist_ok=True, mode=0o755)
                    continue
                if membre.size < 0 or octets + membre.size > EXTRACTION_OCTETS_MAX:
                    break
                source = archive.extractfile(membre)
                if source is None:
                    continue
                cible.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                with cible.open("wb") as sortie:
                    reste = membre.size
                    while reste:
                        bloc = source.read(min(TAILLE_BLOC, reste))
                        if not bloc:
                            raise tarfile.ReadError("fichier tronqué dans l'archive")
                        sortie.write(bloc)
                        reste -= len(bloc)
                cible.chmod(0o644)
                fichiers += 1
                octets += membre.size
    except tarfile.TarError:
        pass
    return fichiers


def dialoguer(hote: str, entete: dict, archive: bytes, labo: Path, sortie=sys.stdout) -> int:
    """Commande du Mac : affiche au fil de l'eau et renvoie le code de retour."""
    resultat = executer(hote, entete, archive, labo, sortie)
    return resultat.code if resultat.code is not None else 1


def executer(hote: str, entete: dict, archive: bytes, labo: Path, sortie=None):
    """Envoie une demande à l'orchestrateur et renvoie un `client.Resultat` détaillé."""
    from .client import Resultat
    morceaux: list[str] = []
    taille_sortie = 0
    erreur = None
    ident = None
    dossier = None
    fin_recue = False
    proc = subprocess.Popen(["ssh", "-o", "BatchMode=yes", "-T", hote, ORCHESTRATEUR],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        proc.stdin.write((json.dumps(entete, ensure_ascii=False) + "\n").encode() + archive)
    except BrokenPipeError:
        pass
    try:
        proc.stdin.close()
    except BrokenPipeError:
        pass
    code = 1
    while ligne := proc.stdout.readline():
        try:
            t = json.loads(ligne)
        except ValueError:
            continue
        if not isinstance(t, dict):
            continue
        if t.get("type") == "sortie":
            texte = t.get("texte", "")
            if taille_sortie < 10 * 1024 * 1024:
                morceaux.append(texte)
                taille_sortie += len(texte)
            if sortie is not None:
                sortie.write(texte)
                sortie.flush()
        elif t.get("type") == "info":
            print(f"[enclume] {t.get('texte', '')}", file=sys.stderr)
        elif t.get("type") == "erreur":
            erreur = str(t.get("message", "erreur de l'orchestrateur"))
            print(f"[enclume] erreur : {erreur}", file=sys.stderr)
            code = None
            break
        elif t.get("type") == "fin":
            fin_recue = True
            taille = t.get("sortie_tar", 0)
            if isinstance(taille, bool) or not isinstance(taille, int) or not 0 <= taille <= SORTIE_TAR_MAX:
                erreur = "taille de l'archive de sortie invalide (64 Mo maximum)"
                print(f"[enclume] erreur : {erreur}", file=sys.stderr)
                proc.stdout.close()
                code = None
                break
            ident = t.get("id")
            if taille > 0 and (not isinstance(ident, str) or not ID_MISSION.fullmatch(ident)):
                erreur = "identifiant de mission invalide dans la réponse"
                print(f"[enclume] erreur : {erreur}", file=sys.stderr)
                proc.stdout.close()
                code = None
                break
            contenu = proc.stdout.read(taille) if taille else b""
            if isinstance(ident, str) and ID_MISSION.fullmatch(ident):
                dossier = labo / "enclume" / ident
            if contenu:
                destination = labo / "enclume" / ident
                n = extraire(contenu, destination)
                print(f"[enclume] {n} fichier(s) rapatrié(s) dans {destination}", file=sys.stderr)
            for ignore in t.get("ignores") or []:
                print(f"[enclume] ignoré : {ignore}", file=sys.stderr)
            if t.get("tronquee"):
                print("[enclume] sortie tronquée à 10 Mo", file=sys.stderr)
            code = int(t.get("code") if t.get("code") is not None else 1)
            break
    proc.wait()
    if not fin_recue and erreur is None:
        erreur = f"connexion à l'Enclume impossible (code ssh {proc.returncode})"
        code = None
    return Resultat(code=code, ident=ident if isinstance(ident, str) else None, dossier=dossier,
                    sortie="".join(morceaux), erreur=erreur)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="enclume", description="Bac à sable de la Forge sur le VPS.")
    sous = p.add_subparsers(dest="action", required=True)
    l = sous.add_parser("lancer")
    l.add_argument("--source", required=True)
    l.add_argument("--ref", default="HEAD")
    l.add_argument("--commande", required=True)
    l.add_argument("--image", choices=("python", "node", "calcul"), default="python")
    l.add_argument("--reseau", choices=("aucun", "paquets"), default="aucun")
    l.add_argument("--duree", default="10m")
    l.add_argument("--cpus", type=float, default=1.0)
    l.add_argument("--memoire", default="2g")
    l.add_argument("--titre")
    sous.add_parser("etat")
    a = sous.add_parser("arreter")
    a.add_argument("id")
    sous.add_parser("nettoyer")
    args = p.parse_args(argv)
    labo = dossier_labo()
    cfg = configuration(labo)
    try:
        if args.action != "lancer":
            entete = {"version": VERSION, "action": args.action}
            if args.action == "arreter":
                entete["id"] = args.id
            return dialoguer(cfg["hote"], entete, b"", labo)
        archive = b""
        if args.source.startswith("https://"):
            source = {"type": "github", "url": valider_url(args.source)}
            nom = args.source.rstrip("/").split("/")[-1]
        else:
            from .client import Source, lancer
            resultat = lancer([Source(Path(args.source).expanduser(), args.ref)], args.commande,
                              image=args.image, reseau=args.reseau, duree_s=_duree(args.duree),
                              memoire_mo=_memoire(args.memoire), cpus=args.cpus, titre=args.titre,
                              labo=labo, sortie=sys.stdout)
            return resultat.code if resultat.code is not None else 1
        titre = (args.titre or f"{nom} : {args.commande}")[:120]
        entete = {"version": VERSION, "action": "lancer", "titre": titre, "source": source,
                  "commande": args.commande, "image": args.image, "reseau": args.reseau,
                  "duree_s": _duree(args.duree), "cpus": args.cpus, "memoire_mo": _memoire(args.memoire)}
    except DemandeInvalide as exc:
        print(f"enclume : {exc}", file=sys.stderr)
        return 2
    ident_local = datetime.now().strftime("%Y%m%d-%H%M%S")
    journaliser(labo, ident_local, f"Claude → Enclume : {titre}", args.reseau)
    code = dialoguer(cfg["hote"], entete, archive, labo)
    journaliser(labo, ident_local, f"Fin : {titre} ({'succès' if code == 0 else 'échec'})", args.reseau)
    return code
