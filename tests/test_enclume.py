import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from enclume import cli, docker as d, superviseur
from enclume.orchestrateur import main as orchestrer
from enclume.protocole import DemandeInvalide, Mission, valider_demande
from enclume.sortie import filtrer_tar


def demande(**surcharge):
    base = {"version": 1, "action": "lancer", "titre": "t", "commande": "pytest",
            "source": {"type": "archive", "taille_archive": 10}, "reseau": "aucun"}
    base.update(surcharge)
    return base


def mission(**surcharge) -> Mission:
    return valider_demande(demande(**surcharge))[1]


# --- protocole -------------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "ext::sh -c touch% /tmp/pwn", "--upload-pack=touch /tmp/pwn", "https://github.com.evil/x/y",
    "http://github.com/a/b", "https://github.com/a/b/../c", "https://github.com/a/b;id",
    "https://github.com/a", "file:///etc/passwd",
])
def test_url_piegees_refusees(url):
    with pytest.raises(DemandeInvalide):
        valider_demande(demande(source={"type": "github", "url": url}, reseau="paquets"))


def test_github_exige_paquets():
    with pytest.raises(DemandeInvalide):
        valider_demande(demande(source={"type": "github", "url": "https://github.com/a/b"}, reseau="aucun"))


@pytest.mark.parametrize("champ, valeur", [
    ("duree_s", 0), ("duree_s", 3601), ("cpus", 3), ("memoire_mo", 4096), ("memoire_mo", 100),
    ("image", "ubuntu"), ("reseau", "tout"), ("commande", "x" * 4001), ("duree_s", True),
])
def test_bornes(champ, valeur):
    with pytest.raises(DemandeInvalide):
        valider_demande(demande(**{champ: valeur}))


def test_champ_inconnu_et_archive_trop_grosse():
    with pytest.raises(DemandeInvalide):
        valider_demande(demande(env={"A": "b"}))
    with pytest.raises(DemandeInvalide):
        valider_demande(demande(source={"type": "archive", "taille_archive": 300 * 1024 * 1024}))


def test_arreter_id_valide_seulement():
    with pytest.raises(DemandeInvalide):
        valider_demande({"version": 1, "action": "arreter", "id": "x; rm -rf /"})
    assert valider_demande({"version": 1, "action": "arreter", "id": "20261217-190000-abcdef"})[1]


# --- arguments docker --------------------------------------------------------------------------

def test_mission_toutes_les_couches():
    args = d.args_mission_creer("i", 1, mission(memoire_mo=1024), None)
    texte = " ".join(args)
    for couche in ["--runtime=runsc", "--read-only", "--user 65534:65534", "--cap-drop=ALL",
                   "--security-opt no-new-privileges", "--ipc=private", "--init", "--pids-limit 256",
                   "--memory 1024m", "--memory-swap 1024m", "--network none", "--log-driver local",
                   "/travail:size=1g,nosuid,nodev,exec"]:
        assert couche in texte
    for interdit in ["-v", "--volume", "--mount", "--privileged", "--device", "docker.sock"]:
        assert interdit not in args and "docker.sock" not in texte


def test_mission_paquets_sur_reseau_interne_avec_relais():
    args = d.args_mission_creer("i", 1, mission(reseau="paquets"), "172.30.0.2")
    assert args[args.index("--network") + 1] == "enclume-interne"
    assert "--env" in args and "HTTPS_PROXY=http://172.30.0.2:3128" in args
    with pytest.raises(ValueError):
        d.args_mission_creer("i", 1, mission(reseau="paquets"), None)


def test_commande_jamais_dans_un_shell_du_vps():
    args = d.args_executer("i", "echo $(touch /tmp/pwn)")
    assert args[:2] == ["docker", "exec"] and args[-1] == "echo $(touch /tmp/pwn)"
    clone = d.args_entree_github("i", "https://github.com/a/b")
    assert clone[-1] == "https://github.com/a/b" and "-- \"$1\"" in clone[-3]


# --- filtrage de la sortie -----------------------------------------------------------------------

def _tar(membres):
    tampon = io.BytesIO()
    with tarfile.open(fileobj=tampon, mode="w") as t:
        for info, contenu in membres:
            t.addfile(info, io.BytesIO(contenu) if contenu is not None else None)
    tampon.seek(0)
    return tampon


def _info(nom, type_=tarfile.REGTYPE, taille=0, cible=""):
    i = tarfile.TarInfo(nom)
    i.type, i.size, i.linkname = type_, taille, cible
    return i


def test_sortie_piegee_filtree():
    source = _tar([
        (_info("sortie/ok.txt", taille=2), b"ok"),
        (_info("sortie/cle", tarfile.SYMTYPE, cible="/home/massi/.ssh/id_ed25519"), None),
        (_info("sortie/dur", tarfile.LNKTYPE, cible="/etc/shadow"), None),
        (_info("sortie/tube", tarfile.FIFOTYPE), None),
        (_info("../evil", taille=1), b"x"),
        (_info("/etc/passwd", taille=1), b"x"),
    ])
    propre = io.BytesIO()
    bilan = filtrer_tar(source, propre)
    propre.seek(0)
    with tarfile.open(fileobj=propre) as t:
        assert [(m.name, m.type) for m in t.getmembers()] == [("sortie/ok.txt", tarfile.REGTYPE)]
    assert len(bilan.ignores) == 5


def test_sortie_plafonds():
    gros = _tar([(_info(f"s/{i}", taille=10), b"0123456789") for i in range(30)])
    bilan = filtrer_tar(gros, io.BytesIO(), octets_max=100, entrees_max=1000)
    assert bilan.octets == 100 and bilan.fichiers == 10
    nombreux = _tar([(_info(f"s/{i}", taille=1), b"x") for i in range(30)])
    assert filtrer_tar(nombreux, io.BytesIO(), entrees_max=5).fichiers == 5


class FluxZeros:
    """Flux synthétique : un préfixe réel, puis autant de zéros que demandé."""

    def __init__(self, prefixe):
        self.prefixe = io.BytesIO(prefixe)

    def read(self, taille=-1):
        bloc = self.prefixe.read(taille)
        if bloc or taille == 0:
            return bloc
        return b"\0" * (taille if taille >= 0 else 64 * 1024)


def test_sortie_fichier_creux_coupe():
    petit = _info("sortie/avant.txt", taille=2)
    enorme = _info("sortie/creux", taille=10 * 1024**3)
    prefixe = petit.tobuf() + b"ok" + b"\0" * 510 + enorme.tobuf()
    propre = io.BytesIO()
    bilan = filtrer_tar(FluxZeros(prefixe), propre, lus_max=1024 * 1024)
    propre.seek(0)
    with tarfile.open(fileobj=propre) as archive:
        assert archive.getnames() == ["sortie/avant.txt"]
    assert bilan.interrompu is True


def test_sortie_avalanche_entrees():
    source = io.BytesIO(b"".join(
        _info(f"sortie/lien-{i}", tarfile.SYMTYPE, cible="cible").tobuf()
        for i in range(10_000)
    ) + b"\0" * 1024)
    bilan = filtrer_tar(source, io.BytesIO())
    assert bilan.interrompu is True
    assert len(bilan.ignores) <= 51
    assert bilan.ignores[-1].startswith("… et ")


def test_sortie_pas_de_decompression():
    source = io.BytesIO()
    with tarfile.open(fileobj=source, mode="w:gz") as archive:
        archive.addfile(_info("sortie/comprime", taille=1), io.BytesIO(b"x"))
    source.seek(0)
    bilan = filtrer_tar(source, io.BytesIO())
    assert bilan.fichiers == 0 and bilan.octets == 0


# --- commande Mac ---------------------------------------------------------------------------------

def _depot(tmp_path, nom):
    depot = tmp_path / nom
    depot.mkdir()
    subprocess.run(["git", "init", "-q", str(depot)], check=True)
    (depot / "a.py").write_text("print(1)\n")
    (depot / ".env").write_text("SECRET=1\n")
    subprocess.run(["git", "-C", str(depot), "add", "a.py"], check=True)
    subprocess.run(["git", "-C", str(depot), "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false",
                    "commit", "-qm", "x"], check=True)
    return depot


def test_archive_sans_fichiers_non_suivis(tmp_path):
    nom, contenu = cli.archive_git(_depot(tmp_path, "veille-ia"), "HEAD")
    with tarfile.open(fileobj=io.BytesIO(contenu)) as t:
        assert nom == "veille-ia" and t.getnames() == ["a.py"]


def test_paquets_refuse_hors_depots_publics(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LABO_IA_DIR", str(tmp_path / "labo"))
    depot = _depot(tmp_path, "hub")
    appele = []
    monkeypatch.setattr(cli, "dialoguer", lambda *a, **k: appele.append(1) or 0)
    assert cli.main(["lancer", "--source", str(depot), "--commande", "ls", "--reseau", "paquets"]) == 2
    assert appele == [] and "dépôts publics" in capsys.readouterr().err


def test_extraction_reste_dans_la_destination(tmp_path):
    contenu = _tar([(_info("sortie/ok.txt", taille=2), b"ok"), (_info("../../hors.txt", taille=1), b"x")])
    assert cli.extraire(contenu.getvalue(), tmp_path / "dest") == 1
    assert (tmp_path / "dest" / "sortie" / "ok.txt").read_bytes() == b"ok"
    assert not (tmp_path / "hors.txt").exists()


def test_extraire_archive_hostile(tmp_path):
    membres = [
        (_info("sortie/relatif", tarfile.SYMTYPE, cible="ok.txt"), None),
        (_info("sortie/absolu", tarfile.SYMTYPE, cible="/etc/passwd"), None),
        (_info("sortie/tube", tarfile.FIFOTYPE), None),
    ]
    membres.extend((_info(f"sortie/f-{i}"), None) for i in range(3000))
    destination = tmp_path / "dest"
    assert cli.extraire(_tar(membres).getvalue(), destination) == 1997
    assert len(list((destination / "sortie").iterdir())) == 1997
    assert not (destination / "sortie" / "relatif").exists()
    assert not (destination / "sortie" / "absolu").exists()
    assert not (destination / "sortie" / "tube").exists()

    # Le membre annonce 60 Mo, mais son contenu n'est volontairement pas alloué.
    grosse = _info("sortie/60mo", taille=60 * 1024 * 1024).tobuf()
    assert cli.extraire(grosse, tmp_path / "gros") == 0


class FauxEntree:
    def __init__(self, casse=False):
        self.casse = casse

    def write(self, _contenu):
        if self.casse:
            raise BrokenPipeError

    def close(self):
        if self.casse:
            raise BrokenPipeError


class FauxSSH:
    def __init__(self, reponse, casse=False):
        self.stdin = FauxEntree(casse)
        self.stdout = io.BytesIO(reponse)

    def wait(self):
        return 0


def _dialoguer_reponse(monkeypatch, tmp_path, trame, contenu=b"", casse=False):
    proc = FauxSSH((json.dumps(trame) + "\n").encode() + contenu, casse)
    monkeypatch.setattr(cli.subprocess, "Popen", lambda *_a, **_k: proc)
    return cli.dialoguer("vps", {}, b"archive", tmp_path)


def test_dialoguer_id_forge(tmp_path, monkeypatch, capsys):
    contenu = _tar([(_info("pwn", taille=1), b"x")]).getvalue()
    trame = {"type": "fin", "id": "../../.ssh", "sortie_tar": len(contenu), "code": 0}
    assert _dialoguer_reponse(monkeypatch, tmp_path, trame, contenu) == 1
    assert "identifiant de mission invalide" in capsys.readouterr().err
    assert not (tmp_path / ".ssh").exists()
    assert not (tmp_path / "enclume").exists()


@pytest.mark.parametrize("taille", [-1, 10**12])
def test_dialoguer_taille_hors_bornes(tmp_path, monkeypatch, capsys, taille):
    trame = {"type": "fin", "id": "../../.ssh", "sortie_tar": taille, "code": 0}
    assert _dialoguer_reponse(monkeypatch, tmp_path, trame) == 1
    assert "taille de l'archive de sortie invalide" in capsys.readouterr().err
    assert not (tmp_path / ".ssh").exists()
    assert not (tmp_path / "enclume").exists()


def test_dialoguer_lit_erreur_apres_tuyau_casse(tmp_path, monkeypatch, capsys):
    trame = {"type": "erreur", "message": "archive refusée"}
    assert _dialoguer_reponse(monkeypatch, tmp_path, trame, casse=True) == 1
    assert "archive refusée" in capsys.readouterr().err


def test_journal_au_format_de_la_vigie(tmp_path):
    cli.journaliser(tmp_path, "x", "Claude → Enclume : essai", "aucun")
    [ligne] = next((tmp_path / "journal").glob("*.jsonl")).read_text().splitlines()
    evt = json.loads(ligne)
    assert evt["agent"] == "enclume" and evt["type"] == "delegation"
    assert evt["resume"] == "Claude → Enclume : essai" and evt["session"] == "enclume-x"


# --- superviseur (faux docker) -------------------------------------------------------------------

class FauxDocker:
    def __init__(self, echec=None):
        self.appels, self.echec = [], echec

    def __call__(self, args, **options):
        self.appels.append(args)
        code = 1 if self.echec and self.echec in " ".join(args) else 0
        sortie = "Accepting HTTP Socket connections" if args[:2] == ["docker", "logs"] else ""
        if args[:2] == ["docker", "inspect"]:
            sortie = "runsc\n" if "{{.HostConfig.Runtime}}" in args else "172.30.0.2\n"
        if options.get("text"):
            return subprocess.CompletedProcess(args, code, sortie, "erreur simulée")
        return subprocess.CompletedProcess(args, code, sortie.encode(), b"erreur simulee")


class FauxPopen:
    def __init__(self, args, **_):
        import os
        self.args = args
        lecture, ecriture = os.pipe()
        os.write(ecriture, b"bonjour\n" if args[1] == "exec" else b"")
        os.close(ecriture)
        self.stdout = open(lecture, "rb")
        self.returncode = 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


def _preparer(tmp_path, **surcharge):
    ident = "20261217-190000-abcdef"
    dossier = tmp_path / "missions" / ident
    dossier.mkdir(parents=True)
    (dossier / "mission.json").write_text(mission(**surcharge).en_json())
    (dossier / "entree.tar").write_bytes(b"x" * 10)
    return ident, dossier


def test_relais_cree_branche_puis_demarre_et_nettoyage(tmp_path):
    ident, dossier = _preparer(tmp_path, reseau="paquets")
    faux = FauxDocker()
    superviseur.superviser(ident, base=tmp_path, run=faux, popen=FauxPopen)
    verbes = [" ".join(a[:3]) for a in faux.appels]
    i_creer = next(i for i, a in enumerate(faux.appels) if a[:2] == ["docker", "create"] and "enclume-relais:1" in a)
    i_brancher = next(i for i, a in enumerate(faux.appels) if a[:3] == ["docker", "network", "connect"])
    i_demarrer = faux.appels.index(d.args_demarrer(d.nom_relais(ident)))
    assert i_creer < i_brancher < i_demarrer
    assert faux.appels[-1] == d.args_supprimer(d.nom_mission(ident), d.nom_relais(ident))
    assert json.loads((dossier / "resultat.json").read_text())["code"] == 0
    assert (dossier / "sortie.log").read_bytes() == b"bonjour\n"
    assert not (dossier / "entree.tar").exists() and verbes


def test_paquets_refuse_sans_pare_feu_et_nettoie(tmp_path):
    ident, dossier = _preparer(tmp_path, reseau="paquets")
    faux = FauxDocker(echec="enclume-pare-feu")
    resultat = superviseur.superviser(ident, base=tmp_path, run=faux, popen=FauxPopen)
    assert "pare-feu" in resultat["erreur"]
    assert not any(a[:2] == ["docker", "create"] for a in faux.appels)
    assert faux.appels[-1][:3] == ["docker", "rm", "-f"]


def test_verrou_une_seule_mission(tmp_path):
    import fcntl
    ident, _ = _preparer(tmp_path)
    verrou = (tmp_path / "verrou").open("w")
    fcntl.flock(verrou, fcntl.LOCK_EX)
    resultat = superviseur.superviser(ident, base=tmp_path, run=FauxDocker(), popen=FauxPopen)
    assert "une autre mission" in resultat["erreur"]


def test_orchestrateur_refuse_une_demande_invalide():
    sortie = io.BytesIO()
    assert orchestrer(io.BytesIO(b'{"version": 1, "action": "lancer", "env": 1}\n'), sortie) == 2
    assert json.loads(sortie.getvalue())["type"] == "erreur"
