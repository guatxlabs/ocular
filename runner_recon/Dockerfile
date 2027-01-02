FROM python:3.11-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates xvfb xdotool \
    libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 \
    libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libpango-1.0-0 \
    libcairo2 libasound2 libgtk-3-0 libdbus-glib-1-2 libxt6 fonts-liberation \
    && rm -rf /var/lib/apt/lists/*
# playwright PINNÉ : son driver parle Juggler, protocole figé par la version du
# navigateur Camoufox installé plus bas. Un écart ne se voit pas au build mais
# au lancement (deadlock de handshake, 180 s). Le couple 1.49.1 / Firefox 159
# est celui qu'on a ESSAYÉ (navigation + capture) : monter l'un impose de
# re-tester l'autre.
# camoufox PINNÉ : la bibliothèque 0.5.x passe à `Browser.new_page()` un
# argument `contrast` que playwright 1.49.1 ne connaît pas (`TypeError`).
# Sans l'extra `geoip` : la base GeoLite n'est lue qu'avec `geoip=True`, que
# `engine.egress_policy` ne pose pas.
RUN pip install --no-cache-dir "camoufox==0.4.11" opencv-python-headless numpy "playwright==1.49.1" pydantic
# Pas de patch coreBundle.js ici : avec playwright==1.49.1 le fichier
# driver/package/lib/coreBundle.js visé par l'ancien sed n'existe plus (le
# sed tournait donc en no-op silencieux, masqué par le `|| true`). La
# résilience aux pages hostiles (Cloudflare/Auth0) qui font mourir le
# driver/navigateur en cours de route est désormais assurée côté
# applicatif : runner_recon/capture.py encaisse toute exception dans
# `main()` et émet quand même un wrapper `OcularResult` valide sur stdout.

# --- Binaire Camoufox : DOIT vivre dans une couche IMAGE en lecture seule, pas
# dans /work (tmpfs éphémère monté au runtime). Au runtime le conteneur tourne
# --user 10001:10001, donc le binaire doit être lisible (pas forcément
# possédé) par cet UID, dans un HOME persistant de l'image (/opt/camoufox) --
# pas /root (racine par défaut du fetch, hors de portée d'un UID non-root au
# runtime) ni /work (tmpfs, recréé vide à chaque démarrage de conteneur).
#
# PAS `python3 -m camoufox fetch` : épingler la BIBLIOTHÈQUE n'épingle pas le
# NAVIGATEUR. `fetch` demande à l'API GitHub la dernière version parue ; à
# bibliothèque constante (0.4.11), un simple rebuild est ainsi passé de Firefox
# 135 à Firefox 159 sans qu'aucune ligne du dépôt ne bouge. L'archive est donc
# désignée par son URL et vérifiée par sha256 — un écart fait ÉCHOUER le build.
#
# Monter le navigateur : changer les trois ARG ensemble (le sha256 est le
# `digest` que GitHub publie pour l'archive), reconstruire, puis `make test-int`.
#
# Deux parties de l'archive ne sont pas installées :
#   - `addons/` : uBlock Origin, que Camoufox charge par défaut. Un outil de
#     capture ne doit rien bloquer (cf. `engine.egress_policy`) ;
#   - `fonts/{M,MW,W}` : polices que `fonts/groups.json` ne fait lire qu'aux
#     identités macOS/Windows (~1,2 Go). Ocular se présente toujours en Linux.
ARG CAMOUFOX_VERSION=159.0
ARG CAMOUFOX_RELEASE=beta.44
ARG CAMOUFOX_SHA256=2fb6566b9a4b6ad649d5e0dd800b83b658180ba36ff5e2bef86a28783763a727
RUN useradd -u 10001 -m runner \
    && mkdir -p /opt/camoufox /work \
    && chown -R 10001:10001 /opt/camoufox /work
ENV HOME=/opt/camoufox
COPY runner_recon/install_camoufox.py /tmp/install_camoufox.py
RUN python3 /tmp/install_camoufox.py "$CAMOUFOX_VERSION" "$CAMOUFOX_RELEASE" "$CAMOUFOX_SHA256" \
        /opt/camoufox/.cache/camoufox \
    && rm /tmp/install_camoufox.py \
    && chown -R 10001:10001 /opt/camoufox

# À part : changer de moteur YARA ne fait pas retélécharger le navigateur.
RUN pip install --no-cache-dir yara-x==1.25.0
COPY engine/ ./engine/
COPY ocular_settings.py ocular_logging.py ./
COPY runner_recon/ ./runner_recon/
# Seul moyen de savoir ce qu'un worker envoie. Camoufox ne lit ce fichier qu'au démarrage ; la
# préférence n'ouvre les fonctions internes du navigateur qu'à lui, à aucune page.
RUN cat runner_recon/request_observer.js >> /opt/camoufox/.cache/camoufox/camoufox.cfg \
    && echo 'pref("general.config.sandbox_enabled", false);' > /opt/camoufox/.cache/camoufox/defaults/pref/ocular.js
COPY runner_recon/vision.py ./vision.py
# vision.py résout son template Turnstile via son PROPRE __file__ (voir
# runner_recon/vision.py) ; comme vision.py est aplati à la racine /app (ligne
# ci-dessus), le template doit être copié au même niveau, pas seulement sous
# runner_recon/ -- sinon `cv2.imread` échoue silencieusement (try/except dans
# capture.py) et la détection Turnstile est un no-op silencieux.
COPY runner_recon/turnstile_checkbox.png ./turnstile_checkbox.png
COPY runner_recon/entrypoint_recon.sh /entrypoint_recon.sh
RUN chmod +x /entrypoint_recon.sh && chown -R 10001:10001 /app
# Livrés avec l'image Python, inutiles une fois tout installé.
RUN python -B -m pip uninstall -y --no-cache-dir setuptools wheel

# --- CORRECTIF CRITIQUE (celui qui débloque le smoke durci) ---
# `HOME=/opt/camoufox` (comme réglé pendant le build ci-dessus) casse tout au
# RUNTIME dès que `--read-only` est appliqué : constaté empiriquement en
# isolant flag par flag (`--cap-drop ALL` seul => OK ; `--read-only`+tmpfs
# seul, SANS cap-drop => bloqué quand même) que c'est spécifiquement
# `--read-only` le coupable, PAS seccomp (testé jusqu'à
# `--security-opt seccomp=unconfined` : même blocage) ni `--cap-drop ALL`
# (testé seul : navigation OK). Sous `--read-only`, `/opt/camoufox` devient
# réellement en lecture seule (couche image) ; or de nombreux composants
# (fontconfig, ICEauthority X11, dconf/GTK, ...) écrivent des fichiers de
# profil/cache sous `$HOME` par défaut -- ces écritures échouent
# silencieusement, et la combinaison finit par bloquer indéfiniment le
# handshake Playwright<->Firefox (`BrowserType.launch` timeout 180s, aucune
# erreur explicite).
#
# Fix : découpler HOME (règle où les composants tiers écrivent leurs
# dotfiles -> DOIT être inscriptible -> /work, tmpfs monté au runtime) de
# XDG_CACHE_HOME (règle où *camoufox* résout son propre binaire/fontconfig
# via `platformdirs.user_cache_dir("camoufox")`, qui consulte XDG_CACHE_HOME
# EN PRIORITÉ sur HOME -- donc rester pointé sur la couche image en lecture
# seule où `install_camoufox.py` a écrit plus haut, sans avoir besoin d'écrire dedans
# au runtime, uniquement de le lire). Vérifié empiriquement : avec ce split,
# le smoke durci complet (cap-drop ALL + read-only + tmpfs + user 10001)
# navigue et émet un wrapper valide.
ENV HOME=/work XDG_CACHE_HOME=/opt/camoufox/.cache TMPDIR=/work DISPLAY=:99
USER 10001
ENTRYPOINT ["/entrypoint_recon.sh"]
