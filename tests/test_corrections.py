"""Tests des corrections de la relecture finale (superviseur, orchestrateur, docker)."""

import io
import json
import os
import subprocess
import time

from enclume import docker as d, orchestrateur, superviseur
from enclume.protocole import valider_demande
from test_enclume import FauxDocker, _preparer


class PopenMuet:
    """Processus qui ferme sa sortie tout de suite mais ne se termine jamais (contournement de la durée)."""

    def __init__(self, args, **_):
        self.args = args
        lecture, ecriture = os.pipe()
        os.close(ecriture)
        self.stdout = open(lecture, "rb")
        self.tue = False

    def wait(self, timeout=None):
        if self.tue:
            return -9
        if timeout is not None:
            time.sleep(timeout)
            raise subprocess.TimeoutExpired(self.args, timeout)
        return 0

    def kill(self):
        self.tue = True


def test_sortie_fermee_ne_contourne_pas_la_duree(tmp_path):
    ident, _ = _preparer(tmp_path, duree_s=2)
    faux = FauxDocker()
    debut = time.monotonic()
    resultat = superviseur.superviser(ident, base=tmp_path, run=faux, popen=PopenMuet)
    assert resultat["code"] == superviseur.CODE_DUREE
    assert time.monotonic() - debut < 6
    assert ["docker", "kill", d.nom_mission(ident)] in faux.appels


def test_conteneur_hors_gvisor_refuse(tmp_path):
    ident, _ = _preparer(tmp_path)

    class SansGvisor(FauxDocker):
        def __call__(self, args, **options):
            res = super().__call__(args, **options)
            if "{{.HostConfig.Runtime}}" in args:
                return subprocess.CompletedProcess(args, 0, "runc\n", "")
            return res

    faux = SansGvisor()
    resultat = superviseur.superviser(ident, base=tmp_path, run=faux)
    assert "gVisor" in resultat["erreur"]
    assert not any(a[:2] == ["docker", "start"] for a in faux.appels)


def test_purge_des_vieux_dossiers(tmp_path):
    (tmp_path / "missions" / "ancien").mkdir(parents=True)
    (tmp_path / "missions" / "courant").mkdir()
    (tmp_path / "missions" / "recent").mkdir()
    vieux = time.time() - 7200
    for nom in ("ancien", "courant"):
        os.utime(tmp_path / "missions" / nom, (vieux, vieux))
    assert superviseur.purger_dossiers(tmp_path, time.time(), sauf="courant") == 1
    assert sorted(p.name for p in (tmp_path / "missions").iterdir()) == ["courant", "recent"]


def test_relais_durci():
    args = d.args_relais_creer("i", 1)
    texte = " ".join(args)
    assert "--ipc=private" in args and "nofile=1024:2048" in texte
    assert texte.count("nosuid,nodev,noexec") == 4


def test_url_avec_segments_points_refusee():
    import pytest
    from enclume.protocole import DemandeInvalide
    for url in ("https://github.com/../..", "https://github.com/a/..", "https://github.com/./b"):
        with pytest.raises(DemandeInvalide):
            valider_demande({"version": 1, "action": "lancer", "titre": "t", "commande": "ls",
                             "reseau": "paquets", "source": {"type": "github", "url": url}})


def test_entete_sans_fin_de_ligne_refuse():
    sortie = io.BytesIO()
    assert orchestrateur.main(io.BytesIO(b'{"version": 1, "action": "etat"}'), sortie) == 2
    assert json.loads(sortie.getvalue())["type"] == "erreur"


def test_archive_ecrite_en_flux_et_dossier_nettoye_si_incomplete(tmp_path):
    from enclume.protocole import Mission
    m = valider_demande({"version": 1, "action": "lancer", "titre": "t", "commande": "ls", "reseau": "aucun",
                         "source": {"type": "archive", "taille_archive": 5_000_000}})[1]
    sortie = io.BytesIO()
    code = orchestrateur.lancer(m, io.BytesIO(b"x" * 1000), sortie, base=tmp_path, run=FauxDocker())
    assert code == 2 and "incomplète" in sortie.getvalue().decode()
    assert list((tmp_path / "missions").iterdir()) == []
