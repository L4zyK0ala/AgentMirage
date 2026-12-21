NODE_BIN ?= $(HOME)/.local/opt/node-v22.23.5-linux-x64/bin
export PATH := $(NODE_BIN):$(PATH)
export WRANGLER_SEND_METRICS := false
PY ?= .venv/bin/python

.PHONY: compile check test test-py test-js dev venv up logs setup demo screenshots

compile:            ## validate agentmirage/rules/catalog.yaml and regenerate edge/src/generated/
	$(PY) -m agentmirage compile

check:              ## catalog + shared vectors + generated files up to date
	$(PY) -m agentmirage check

test-py:
	$(PY) -m unittest discover -s tests

test-js:
	cd edge && npm test

test: check test-py test-js

dev:                ## local gateway + core; needs an origin on 127.0.0.1:8199
	cd edge && npm run db:local && npm run dev

venv:               ## local Python env for tests (aiohttp, pyyaml)
	$(HOME)/.local/opt/uv-venv/bin/uv venv -q .venv --python 3.13
	$(HOME)/.local/opt/uv-venv/bin/uv pip install -q --python .venv/bin/python -r requirements.txt

DEPLOY ?= deploy
up:                 ## build and start what `agentmirage setup` wrote to $(DEPLOY)/ (Docker needs sudo here)
	sudo docker compose -f $(DEPLOY)/docker-compose.yml --env-file $(DEPLOY)/.env up -d --build

logs:
	sudo docker compose -f $(DEPLOY)/docker-compose.yml --env-file $(DEPLOY)/.env logs -f --tail 50 proxy

demo:               ## a week of synthetic traffic in demo/, then the console on 127.0.0.1:8140
	$(PY) tools/demo.py build && $(PY) tools/demo.py serve

screenshots:        ## rebuild the demo and retake docs/img/*.png (needs Chrome or Chromium)
	$(PY) tools/demo.py build && $(PY) tools/demo.py shots

setup:              ## interactive setup wizard
	$(PY) -m agentmirage setup

# Site-specific targets live in local.mk (not committed).
-include local.mk
