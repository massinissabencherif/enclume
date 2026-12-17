"""Arguments `docker` de l'Enclume : fonctions pures, jamais de chaîne shell, jamais de montage de l'hôte."""

from __future__ import annotations

from .protocole import Mission

RESEAU_INTERNE = "enclume-interne"
RESEAU_SORTIE = "enclume-sortie"
PORT_RELAIS = 3128
IMAGES = {"python": "enclume-python:1", "node": "enclume-node:1", "calcul": "enclume-calcul:1"}
IMAGE_RELAIS = "enclume-relais:1"


def nom_mission(ident: str) -> str:
    return f"enclume-mission-{ident}"


def nom_relais(ident: str) -> str:
    return f"enclume-relais-{ident}"


def _etiquettes(ident: str, expire: int) -> list[str]:
    return ["--label", f"enclume.mission={ident}", "--label", f"enclume.expire={expire}"]


def environnement(reseau: str, ip_relais: str | None) -> dict[str, str]:
    env = {
        "HOME": "/tmp/home",
        "TMPDIR": "/tmp",
        "XDG_CACHE_HOME": "/tmp/cache",
        "PIP_CACHE_DIR": "/tmp/pip-cache",
        "UV_CACHE_DIR": "/tmp/uv-cache",
        "NPM_CONFIG_CACHE": "/tmp/npm-cache",
        "GIT_ALLOW_PROTOCOL": "https",
        "GIT_TERMINAL_PROMPT": "0",
    }
    if reseau == "paquets":
        if not ip_relais:
            raise ValueError("adresse du relais manquante")
        relais = f"http://{ip_relais}:{PORT_RELAIS}"
        for cle in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
                    "npm_config_proxy", "npm_config_https_proxy"):
            env[cle] = relais
        env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1"
    return env


def args_mission_creer(ident: str, expire: int, mission: Mission, ip_relais: str | None) -> list[str]:
    args = [
        "docker", "create", "--runtime=runsc", "--name", nom_mission(ident), *_etiquettes(ident, expire),
        "--read-only", "--user", "65534:65534", "--cap-drop=ALL", "--security-opt", "no-new-privileges",
        "--ipc=private", "--init", "--pids-limit", "256", "--ulimit", "nofile=1024:2048",
        "--cpus", str(mission.cpus), "--memory", f"{mission.memoire_mo}m",
        "--memory-swap", f"{mission.memoire_mo}m",
        "--tmpfs", "/travail:size=1g,nosuid,nodev,exec", "--tmpfs", "/tmp:size=512m,nosuid,nodev,exec",
        "--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=1", "--log-opt", "compress=false",
        "--network", RESEAU_INTERNE if mission.reseau == "paquets" else "none",
    ]
    for cle, valeur in environnement(mission.reseau, ip_relais).items():
        args += ["--env", f"{cle}={valeur}"]
    args += [IMAGES[mission.image], "sleep", "infinity"]
    return args


def args_relais_creer(ident: str, expire: int) -> list[str]:
    return [
        "docker", "create", "--runtime=runsc", "--name", nom_relais(ident), *_etiquettes(ident, expire),
        "--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges", "--ipc=private",
        "--memory", "256m", "--memory-swap", "256m", "--cpus", "0.5", "--pids-limit", "64",
        "--ulimit", "nofile=1024:2048",
        "--tmpfs", "/tmp:size=32m,nosuid,nodev,noexec", "--tmpfs", "/var/run:size=1m,nosuid,nodev,noexec",
        "--tmpfs", "/var/log/squid:size=8m,nosuid,nodev,noexec",
        "--tmpfs", "/var/spool/squid:size=8m,nosuid,nodev,noexec", "--user", "proxy",
        "--log-driver", "local", "--log-opt", "max-size=1m", "--log-opt", "max-file=1", "--log-opt", "compress=false",
        "--network", RESEAU_SORTIE, IMAGE_RELAIS,
    ]


def args_relais_brancher(ident: str) -> list[str]:
    return ["docker", "network", "connect", RESEAU_INTERNE, nom_relais(ident)]


def args_demarrer(nom: str) -> list[str]:
    return ["docker", "start", nom]


def args_ip_relais(ident: str) -> list[str]:
    return ["docker", "inspect", "--format",
            "{{(index .NetworkSettings.Networks \"" + RESEAU_INTERNE + "\").IPAddress}}", nom_relais(ident)]


def args_entree_archive(ident: str) -> list[str]:
    return ["docker", "exec", "-i", nom_mission(ident), "sh", "-c",
            "mkdir -p /travail/source /travail/sortie && tar -xf - -C /travail/source"]


def args_entree_github(ident: str, url: str) -> list[str]:
    return ["docker", "exec", nom_mission(ident), "sh", "-c",
            'mkdir -p /travail/sortie && git clone --depth 1 -- "$1" /travail/source', "clone", url]


def args_executer(ident: str, commande: str) -> list[str]:
    # La commande n'est interprétée que par le `sh` du conteneur, jamais par un shell du VPS.
    return ["docker", "exec", "-w", "/travail/source", nom_mission(ident), "sh", "-c", commande]


def args_extraire_sortie(ident: str) -> list[str]:
    # `docker cp` ne lit pas les tmpfs : l'archive est produite dans le conteneur, puis filtrée comme hostile.
    return ["docker", "exec", "-w", "/travail", nom_mission(ident), "tar", "-cf", "-", "sortie"]


def args_supprimer(*noms: str) -> list[str]:
    return ["docker", "rm", "-f", *noms]
