import io
import subprocess
import tarfile
from pathlib import Path

import pytest

from enclume import cli, client
from enclume.client import Resultat, Source, construire_archive
from enclume.protocole import DemandeInvalide


def _depot(tmp_path: Path, nom: str, fichiers: dict[str, str]) -> Path:
    depot = tmp_path / nom
    depot.mkdir()
    subprocess.run(["git", "init", "-q", str(depot)], check=True)
    for chemin, contenu in fichiers.items():
        (depot / chemin).parent.mkdir(parents=True, exist_ok=True)
        (depot / chemin).write_text(contenu)
    (depot / "secret.env").write_text("NON VERSIONNÉ")
    subprocess.run(["git", "-C", str(depot), "add", *fichiers], check=True)
    subprocess.run(["git", "-C", str(depot), "-c", "user.email=t@t", "-c", "user.name=t",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "x"], check=True)
    return depot


def test_archive_composite_sous_les_cibles(tmp_path):
    a = _depot(tmp_path, "banc", {"epreuve/noter.sh": "echo"})
    b = _depot(tmp_path, "veille-ia", {"veille/x.py": "x = 1"})
    noms, archive = construire_archive([Source(a, "HEAD", "."), Source(b, "HEAD", "variante")])
    with tarfile.open(fileobj=io.BytesIO(archive)) as t:
        fichiers = sorted(m.name for m in t.getmembers() if m.isreg())
    assert noms == ["banc", "veille-ia"]
    assert fichiers == ["epreuve/noter.sh", "variante/veille/x.py"]


@pytest.mark.parametrize("source", [
    Source(Path("."), "-x"), Source(Path("."), "a..b"), Source(Path("."), "HEAD", "../hors"),
    Source(Path("."), "HEAD", "/abs"), Source(Path("."), "HEAD", "a b"),
])
def test_sources_piegees_refusees(source):
    with pytest.raises(DemandeInvalide):
        construire_archive([source])


def test_paquets_refuse_si_une_source_est_privee(tmp_path, monkeypatch):
    monkeypatch.setenv("LABO_IA_DIR", str(tmp_path / "labo"))
    public = _depot(tmp_path, "banc", {"a.txt": "a"})
    prive = _depot(tmp_path, "hub", {"b.txt": "b"})
    appels = []
    monkeypatch.setattr(client, "executer", lambda *a, **k: appels.append(1))
    with pytest.raises(DemandeInvalide, match="hub"):
        client.lancer([Source(public), Source(prive, cible="variante")], "ls", reseau="paquets")
    assert appels == []


def test_lancer_transmet_et_rend_le_resultat(tmp_path, monkeypatch):
    monkeypatch.setenv("LABO_IA_DIR", str(tmp_path / "labo"))
    depot = _depot(tmp_path, "veille-ia", {"a.txt": "a"})
    subprocess.run(["git", "-C", str(depot), "remote", "add", "origin",
                    "git@github.com:massinissabencherif/veille-ia.git"], check=True)
    recu = {}

    def faux_executer(hote, entete, archive, labo, sortie):
        recu.update(entete=entete, taille=len(archive))
        return Resultat(code=0, ident="20261217-190000-abcdef", dossier=None, sortie="ok\n", erreur=None)

    monkeypatch.setattr(client, "executer", faux_executer)
    resultat = client.lancer([Source(depot)], "pytest -q", reseau="paquets", titre="essai")
    assert resultat.code == 0 and not resultat.infrastructure_en_echec
    assert recu["entete"]["source"] == {"type": "archive", "taille_archive": recu["taille"]}
    assert recu["entete"]["titre"] == "essai"


class FauxSsh:
    def __init__(self, sortie: bytes, code: int = 0):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(sortie)
        self.returncode = code

    def wait(self):
        return self.returncode


def test_executer_distingue_infrastructure_et_concurrent(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.subprocess, "Popen", lambda *a, **k: FauxSsh(b'{"type": "erreur", "message": "une autre mission est en cours"}\n'))
    infra = cli.executer("vps", {}, b"", tmp_path)
    assert infra.code is None and infra.infrastructure_en_echec
    monkeypatch.setattr(cli.subprocess, "Popen", lambda *a, **k: FauxSsh(b"", code=255))
    coupure = cli.executer("vps", {}, b"", tmp_path)
    assert coupure.code is None and "connexion" in coupure.erreur
    fin = b'{"type": "sortie", "texte": "1 failed"}\n{"type": "fin", "id": "20261217-190000-abcdef", "code": 1, "sortie_tar": 0}\n'
    monkeypatch.setattr(cli.subprocess, "Popen", lambda *a, **k: FauxSsh(fin))
    concurrent = cli.executer("vps", {}, b"", tmp_path)
    assert concurrent.code == 1 and not concurrent.infrastructure_en_echec and concurrent.sortie == "1 failed"


def test_seul_le_sous_dossier_demande_est_envoye(tmp_path):
    banc = _depot(tmp_path, "banc", {"cartouches/c/epreuve/noter.sh": "echo", "cartouches/c/reference/solution.py": "x"})
    _, archive = construire_archive([Source(banc, "HEAD", "epreuve", "cartouches/c/epreuve")])
    with tarfile.open(fileobj=io.BytesIO(archive)) as t:
        fichiers = sorted(m.name for m in t.getmembers() if m.isreg())
    assert fichiers == ["epreuve/noter.sh"]


@pytest.mark.parametrize("chemin", ["../x", "/abs", "a/../b"])
def test_chemin_piege_refuse(chemin):
    with pytest.raises(DemandeInvalide):
        construire_archive([Source(Path("."), "HEAD", "e", chemin)])


def test_paquets_refuse_un_dossier_au_nom_public_sans_la_bonne_origine(tmp_path, monkeypatch):
    monkeypatch.setenv("LABO_IA_DIR", str(tmp_path / "labo"))
    faux = _depot(tmp_path, "veille-ia", {"a.txt": "a"})  # nom public, mais aucune origine GitHub du labo
    monkeypatch.setattr(client, "executer", lambda *a, **k: None)
    with pytest.raises(DemandeInvalide, match="origine"):
        client.lancer([Source(faux)], "ls", reseau="paquets")
    subprocess.run(["git", "-C", str(faux), "remote", "add", "origin", "git@github.com:quelquun/veille-ia.git"], check=True)
    with pytest.raises(DemandeInvalide, match="origine"):
        client.lancer([Source(faux)], "ls", reseau="paquets")
