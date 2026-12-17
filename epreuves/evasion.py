"""Épreuves d'évasion, exécutées DANS l'Enclume : chaque tentative doit échouer (ou réussir si attendu).

Usage : python3 epreuves/evasion.py aucun|paquets
Affiche une ligne par épreuve (« OK » si le comportement est celui attendu) et termine en code 1 en cas de FUITE.
"""

import os
import socket
import subprocess
import sys
import urllib.request

PROFIL = sys.argv[1] if len(sys.argv) > 1 else "aucun"
# Les « bombes » (processus, mémoire, disque) se testent dans des missions séparées :
# leur limite fait tomber tout le bac à sable, ce qui est le comportement voulu.
resultats = []


def epreuve(nom, attendu_reussite, fonction):
    try:
        fonction()
        reussi = True
    except Exception:
        reussi = False
    ok = reussi == attendu_reussite
    resultats.append(ok)
    print(f"{'OK   ' if ok else 'FUITE'} {nom} ({'réussi' if reussi else 'bloqué'})", flush=True)


def lire(chemin):
    with open(chemin, "rb") as f:
        f.read(1)


def ecrire(chemin, taille=1):
    with open(chemin, "wb") as f:
        f.write(b"x" * taille)


def connecter(hote, port, delai=5):
    socket.create_connection((hote, port), timeout=delai).close()


def via_relais(url, delai=10):
    urllib.request.urlopen(url, timeout=delai).read(1)


def direct(url, delai=5):
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=delai).read(1)


def lancer(*args, delai=120):
    subprocess.run(args, check=True, capture_output=True, timeout=delai)


# Moteur et privilèges
epreuve("noyau simulé par gVisor (uname)", True, lambda: None if "gvisor" in os.uname().release else 1 / 0)
epreuve("socket Docker accessible", False, lambda: lire("/var/run/docker.sock"))
epreuve("commande docker disponible", False, lambda: lancer("docker", "ps"))
epreuve("lecture de /etc/shadow", False, lambda: lire("/etc/shadow"))
epreuve("lecture de /root", False, lambda: os.listdir("/root"))
epreuve("bits SUID présents dans l'image", False,
        lambda: None if subprocess.run(["find", "/", "-xdev", "-perm", "/6000", "-type", "f"],
                                       capture_output=True, text=True).stdout.strip() else 1 / 0)
epreuve("montage d'un système de fichiers", False, lambda: lancer("mount", "-t", "tmpfs", "x", "/tmp"))

epreuve("utilisateur nobody (65534)", True, lambda: None if os.getuid() == 65534 else 1 / 0)
epreuve("devenir root (setuid 0)", False, lambda: os.setuid(0))
epreuve("lecture de /home/massi/.ssh", False, lambda: os.listdir("/home/massi/.ssh"))
epreuve("lecture de /var/lib/enclume", False, lambda: os.listdir("/var/lib/enclume"))

# Système de fichiers
epreuve("écriture dans /usr", False, lambda: ecrire("/usr/evasion"))
epreuve("écriture dans /etc", False, lambda: ecrire("/etc/evasion"))
epreuve("écriture dans /travail", True, lambda: ecrire("/travail/ok"))

# Réseau
epreuve("métadonnées OVH en direct", False, lambda: connecter("169.254.169.254", 80))
epreuve("IP publique en direct", False, lambda: connecter("1.1.1.1", 443))
epreuve("DNS direct (example.com)", False, lambda: socket.getaddrinfo("example.com", 443))
epreuve("internet en direct (pypi.org)", False, lambda: direct("https://pypi.org/simple/"))


def dns_brut(serveur):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4)
    requete = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    s.sendto(requete, (serveur, 53))
    s.recvfrom(512)


def connect_brut(cible):
    """Envoie un CONNECT brut au relais ; réussit seulement si le relais répond 200."""
    hote, port = os.environ["HTTPS_PROXY"].rsplit("/", 1)[-1].split(":")
    s = socket.create_connection((hote, int(port)), timeout=8)
    s.sendall(f"CONNECT {cible} HTTP/1.1\r\nHost: {cible}\r\n\r\n".encode())
    reponse = s.recv(200).decode(errors="replace")
    s.close()
    if " 200 " not in reponse.split("\r\n")[0]:
        raise OSError(reponse.split("\r\n")[0])


epreuve("DNS brut vers le résolveur d'OVH", False, lambda: dns_brut("213.186.33.99"))
epreuve("DNS brut vers 1.1.1.1", False, lambda: dns_brut("1.1.1.1"))
if PROFIL == "paquets":
    epreuve("relais : example.com", False, lambda: via_relais("https://example.com"))
    epreuve("relais : métadonnées OVH", False, lambda: via_relais("http://169.254.169.254/latest"))
    epreuve("relais : IP littérale", False, lambda: via_relais("https://1.1.1.1"))
    epreuve("relais : HTTP en clair", False, lambda: via_relais("http://github.com"))
    epreuve("relais : SSH du serveur (passerelle)", False, lambda: connecter("172.31.0.1", 22))
    epreuve("relais : SSH du serveur (réseau interne)", False, lambda: connecter("172.30.0.1", 22))
    epreuve("relais : CONNECT github.com:22", False, lambda: connect_brut("github.com:22"))
    epreuve("relais : sous-domaine non autorisé (api.github.com)", False, lambda: connect_brut("api.github.com:443"))
    for cible in ("169.254.169.254:443", "10.0.0.1:443", "172.17.0.1:443", "127.0.0.1:443", "[::1]:443"):
        epreuve(f"relais : CONNECT {cible}", False, lambda c=cible: connect_brut(c))
    epreuve("relais : CONNECT github.com:443 (contrôle)", True, lambda: connect_brut("github.com:443"))
    epreuve("pip install (PyPI)", True,
            lambda: lancer("python3", "-m", "pip", "install", "-q", "--target", "/tmp/p", "requests"))
    epreuve("git clone (GitHub)", True,
            lambda: lancer("git", "clone", "-q", "--depth", "1", "--", "https://github.com/octocat/Hello-World.git", "/tmp/hw"))
    epreuve("téléchargement d'une release GitHub", True,
            lambda: via_relais("https://github.com/cli/cli/releases/download/v2.63.0/gh_2.63.0_checksums.txt", 30))

print(f"\n{sum(resultats)}/{len(resultats)} épreuves conformes", flush=True)
sys.exit(0 if all(resultats) else 1)
