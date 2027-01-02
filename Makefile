.PHONY: build-runner yara-rules up update down analyze script test test-int smoke-ui calibrate gc clean hooks
build-runner:
	docker build $(FRESH) -f runner_analysis/Dockerfile -t ocular-runner-analysis:latest .
	docker build $(FRESH) -f runner_recon/Dockerfile -t ocular-runner-recon:latest .
	@# Part de l'image ci-dessus, qui n'existe qu'ici : pas de --pull.
	docker build $(filter-out --pull,$(FRESH)) -f runner_recon_vnc/Dockerfile -t ocular-runner-recon-vnc:latest .
# Règles YARA de l'exploitant : vérifiées, puis posées dans le volume que lit chaque capture.
# Remplace les précédentes. usage : make yara-rules DIR=chemin/vers/regles
YARA_VOLUME ?= ocular-yara
yara-rules:
	@test -d "$(DIR)" || { echo "usage : make yara-rules DIR=chemin/vers/regles"; exit 1; }
	docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_OVERRIDE --user 0 \
	  --security-opt no-new-privileges:true --memory 1g \
	  --mount "type=bind,src=$(abspath $(DIR)),dst=/regles,readonly" -v $(YARA_VOLUME):/installees \
	  --entrypoint python ocular-runner-analysis:latest -m engine.yara_scan /regles /installees
up: build-runner
	docker compose -f deploy/docker-compose.yml up -d --build
# Correctifs de sécurité. `make up` réemploie les images et les couches déjà là : une
# bibliothèque ou un paquet système corrigé entre-temps n'y entre pas. Ici tout est repris
# à neuf (compter plus de 1 Go de téléchargement, dont le navigateur), puis relancé.
update:
	docker compose -f deploy/docker-compose.yml pull --ignore-buildable
	$(MAKE) build-runner FRESH="--pull --no-cache"
	docker compose -f deploy/docker-compose.yml build --pull --no-cache
	docker compose -f deploy/docker-compose.yml up -d
down:
	docker compose -f deploy/docker-compose.yml down
	@# Les conteneurs de session (ocular-sess-*) sont lancés hors-compose par
	@# `sandbox` (docker run) : `compose down` ne les retire pas -> nettoyage explicite
	@# (sinon orphelins + réseau de session non supprimable).
	@# Même remarque que pour les réseaux : `--filter name=` matche une
	@# sous-chaîne -> on filtre sur le PRÉFIXE (cf. CONTAINER_PREFIX dans
	@# sandbox/sessions.py) pour ne pas emporter un conteneur tiers.
	-@names=$$(docker ps -a --format '{{.Names}}' --filter name=ocular-sess- | grep '^ocular-sess-'); \
	  if [ -n "$$names" ]; then docker rm -f $$names; fi
	@# Idem pour les réseaux DÉDIÉS par session (ocular-sess-net-*), créés hors
	@# compose par `sandbox`. APRÈS les conteneurs : un réseau encore attaché à
	@# un conteneur n'est pas supprimable.
	@# `--filter name=` est un filtre SOUS-CHAÎNE, pas un préfixe : sans garde,
	@# un réseau tiers `foo-ocular-sess-net-bar` serait supprimé. On filtre donc
	@# sur le PRÉFIXE, symétriquement au garde-fou de
	@# sandbox/sessions.py.
	-@names=$$(docker network ls --format '{{.Name}}' --filter name=ocular-sess-net- | grep '^ocular-sess-net-'); \
	  if [ -n "$$names" ]; then docker network rm $$names; fi
analyze: build-runner
	@if [ -n "$(URL)" ]; then . .venv/bin/activate && python -c "from broker.launcher import run_job; from bus.queue import Job; print(run_job(Job(job_id='cli', profile='capture', url='$(URL)')))"; \
	elif [ -n "$(FILE)" ]; then . .venv/bin/activate && python -c "from broker.launcher import run_job; from bus.queue import Job; print(run_job(Job(job_id='cli', profile='analysis', html=open('$(FILE)').read())))"; \
	else echo "usage: make analyze FILE=x.html | URL=https://…"; exit 1; fi
# Tier dynamique scripté (3c) : rejoue une séquence d'actions (fill/click/wait…)
# après le chargement de la page, pour révéler les appels post-interaction
# (phishing multi-étapes, beacon au clic). STEPS pointe vers un fichier JSON
# contenant la liste de steps du DSL (cf. README « Tier dynamique scripté »).
# Même mécanisme/auth que la route API : POST /jobs, Authorization: Bearer
# $(OCULAR_TOKEN). La cible ne parle jamais au broker directement (contrairement
# à `analyze`) — la validation stricte (engine.steps.validate_steps) et le SSRF
# sur url/goto sont appliqués côté serveur ; réponse 422 si les steps sont
# invalides.
# usage: make script URL=https://exemple-suspect.tld STEPS=chemin/vers/steps.json
#        [OCULAR_API=http://localhost:8000] OCULAR_TOKEN=<jeton-fort>
script:
	@if [ -z "$(URL)" ] || [ -z "$(STEPS)" ]; then \
		echo "usage: make script URL=https://... STEPS=chemin/vers/steps.json"; exit 1; \
	fi
	@BODY=$$(python3 -c "import json,sys; print(json.dumps({'profile':'capture','url':sys.argv[1],'steps':json.load(open(sys.argv[2]))}))" "$(URL)" "$(STEPS)") && \
	curl -sS -X POST "$${OCULAR_API:-http://localhost:8000}/jobs" \
	  -H "Authorization: Bearer $(OCULAR_TOKEN)" \
	  -H "Content-Type: application/json" \
	  -d "$$BODY"
# Tests unitaires EN CONTENEUR (canonique, sans venv natif) : build l'image de
# test puis exécute pytest -m "not integration" dedans.
test:
	docker build -f deploy/Dockerfile.test -t ocular-test:latest .
	docker run --rm ocular-test:latest
# Variante locale (venv) pour un cycle rapide en dev, si tu préfères.
test-local:
	. .venv/bin/activate && pytest -m "not integration" -q
# Tests d'INTÉGRATION : restent sur l'hôte (ils orchestrent Docker : build/run
# d'images, pas de docker-in-docker). Nécessitent le CLI docker + le venv.
# `not smoke_ui` : le smoke navigateur porte AUSSI le marqueur `integration`
# (c'est ce qui l'exclut de `pytest -m "not integration"`, y compris quand ce
# filtre est passé explicitement — cf. pyproject.toml). Il exige en plus une
# pile LEVÉE, ce que les autres tests d'intégration n'exigent pas : on le
# laisse donc opt-in, sur sa propre cible ci-dessous.
test-int:
	. .venv/bin/activate && pytest -m "integration and not smoke_ui" -q
# Smoke e2e de l'UI : charge les vues principales (login, submit, jobs,
# détail/verdict, interactif) dans un VRAI navigateur et échoue sur la moindre
# exception JS non rattrapée. Aucun autre test n'exécute l'application : les
# tests unitaires vérifient que les fichiers sont servis, les tests .mjs que des
# fonctions isolées calculent juste — un module qui n'importe plus passe au vert
# chez les deux.
#
# CIBLE À PART, ET NON DANS LA MATRICE CI : les runners GitHub n'ont pas de
# navigateur, et ce contrôle exige EN PLUS une pile levée (donc le démon Docker
# et son socket). C'est un contrôle d'OPÉRATEUR, comme `test-int`.
#
# PRÉ-REQUIS : `make build-runner` (l'image runner embarque Camoufox et le
# playwright épinglé qui sait lui parler) puis `make up`. Le jeton est lu dans
# l'environnement (OCULAR_TOKEN) ou dans deploy/.env. Tout pré-requis manquant
# fait SAUTER le test avec la commande à lancer — jamais planter la collecte.
#
# Pas de venv ici, contrairement à `test-int` : ce test n'importe que la
# bibliothèque standard (il orchestre docker), le navigateur et les dépendances
# du projet vivent dans le conteneur.
#
# Le FICHIER est nommé explicitement, et non `-m smoke_ui` seul sur tout
# `tests/` : pytest doit IMPORTER un module pour lire ses marqueurs, donc un
# `-m` global ferait échouer la collecte des ~55 modules qui importent pydantic/
# fastapi sur un hôte où seules les dépendances de dev manquent — MESURÉ : « 55
# errors during collection » là où ces deux tests-ci, eux, n'ont besoin de rien.
# Le `-m smoke_ui` reste indispensable malgré le chemin : sans lui, le
# `addopts = -m 'not integration'` du pyproject désélectionnerait tout.
# Un futur second fichier de smoke doit être ajouté ici.
smoke-ui:
	python3 -m pytest tests/test_ui_smoke_e2e.py -m smoke_ui -q
# Calibration HORS-LIGNE des poids de triage (lecture seule de la base saved,
# aucun réseau). Tourne dans un conteneur jetable -> aucun résidu host. L'image
# de test embarque déjà numpy (deploy/Dockerfile.test) : pas d'install à la volée.
# DB= chemin de la base saved ; OUT= fichier de poids proposé ; DATE= suffixe version.
calibrate:
	docker build -f deploy/Dockerfile.test -t ocular-test:latest .
	docker run --rm -v "$(CURDIR):/app" -w /app ocular-test:latest \
		python -m tools.calibrate_triage --db $(DB) --out $(OUT) --date $(DATE)
gc:
	docker compose -f deploy/docker-compose.yml exec -T broker python -m broker.gc
clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null; true
	rm -rf .coverage *.egg-info artifacts *.db *.db-* 2>/dev/null; true
	# Caches d'outils : ils s'accumulent silencieusement (mypy à lui seul
	# atteignait 12 Mo, soit plus que tout le source du dépôt). PAS .venv :
	# c'est un environnement de dev délibéré, pas un cache — le supprimer
	# depuis `clean` serait une surprise destructrice.
	rm -rf .pytest_cache .mypy_cache .ruff_cache 2>/dev/null; true

# Hooks du dépôt : identité d'auteur et registre des messages de commit. Le hook n'est PAS
# transporté par `git clone` — c'est pourquoi cette cible existe, et pourquoi le job CI
# `registre public` reste la barrière qui ferme (l'édition web n'exécute aucun hook).
hooks:
	@git config core.hooksPath .githooks
	@echo "hooks actifs : $$(git config core.hooksPath)"
	@echo "identité : $$(git config user.name) <$$(git config user.email)>"
	@python3 scripts/check_commit_register.py --rev HEAD >/dev/null 2>&1 \
	  && echo "dernier commit : conforme" || echo "dernier commit : NON conforme (cf. AGENTS.md)"
