# L'Enclume

Bac à sable de la Forge : exécuter du **code étranger** sur un VPS sans qu'il puisse toucher au serveur, aux secrets,
au réseau ni durer au-delà de sa mission. Docker + **gVisor** (`runsc`), isolation par couches, prouvée par des
épreuves d'évasion.

- `images/` : images de mission (`enclume-python`, `enclume-node`) et relais filtrant (`enclume-relais`, Squid durci),
  bases épinglées par empreinte.
- `vps/` : règles de pare-feu (`enclume-pare-feu`, chaîne `DOCKER-USER` + `INPUT`) et leur unité de démarrage.

Leçons de construction (gVisor) :
- le conteneur ne voit que les interfaces réseau présentes **à son démarrage** : `create`, `network connect`, puis
  `start` ;
- le DNS interne de Docker ne fonctionne pas sous gVisor : le relais résout lui-même (`dns_nameservers`) ;
- Squid doit écouter explicitement en IPv4 (`http_port 0.0.0.0:3128`).
