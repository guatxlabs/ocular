FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

WORKDIR /app
# La version de playwright FIXE celle de Chromium. C'est un navigateur qui ouvre du HTML
# hostile : à monter à chaque correctif de sécurité de Chromium
# (cf. docs/DEPLOY-SECURITY.md §2.6).
RUN pip install --no-cache-dir playwright==1.66.1 "pydantic>=2.13.4" yara-x==1.25.0

# Le seul Chromium sans interface : ni Firefox, ni WebKit, ni outils de développement.
# playwright télécharge sans vérifier d'empreinte ; on contrôle donc le binaire installé.
# `libatomic1` : dont dépend le Node livré avec playwright.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/browsers
ARG CHROMIUM_SHA256=f97d08df3502f909fdcaec1d608ae12b3e0e9b461aa9414e6335a43aa1c764ad
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && playwright install --with-deps --only-shell chromium \
    && echo "$CHROMIUM_SHA256  $(echo /opt/browsers/chromium_headless_shell-*/*/chrome-headless-shell)" | sha256sum -c - \
    && rm -rf /var/lib/apt/lists/*

COPY runner_analysis/leave_shared_workers.py /tmp/
RUN python /tmp/leave_shared_workers.py "$(python -c 'import os, playwright; print(os.path.dirname(playwright.__file__))')/driver/package/lib/coreBundle.js" \
    && rm /tmp/leave_shared_workers.py

COPY engine/ ./engine/
COPY runner_analysis/ ./runner_analysis/
# Capture légère (`runner_recon.light`) : les relevés de la capture, sous ce Chromium.
COPY runner_recon/*.py ./runner_recon/
COPY ocular_settings.py ocular_logging.py ./

# Utilisateur non privilégié
RUN useradd -u 10001 -m runner

# Le conteneur tourne avec --read-only + --tmpfs /work:...  (seul répertoire
# inscriptible à l'exécution). Chromium a besoin d'un HOME/TMPDIR inscriptible
# pour son profil utilisateur et ses fichiers de verrouillage : on les fait
# pointer vers /work plutôt que /home/runner (en lecture seule à l'exécution).
ENV HOME=/work
ENV TMPDIR=/work
# /work est le SEUL point d'écriture au runtime (HOME/TMPDIR de Chromium). Le runtime DOIT
# monter --tmpfs /work:size=...,mode=1777 (cf. sandbox/containers.py) : sans ce flag, /work reste
# root:root en lecture seule et Chromium échoue silencieusement.
RUN mkdir -p /work

USER 10001

ENTRYPOINT ["python", "-m", "runner_analysis.render"]
