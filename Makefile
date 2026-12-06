# kaspa-pq-wallet: developer tasks
# `make test` runs the full stdlib Python suite (no dependencies).

PY ?= $(if $(wildcard .venv/bin/python3),.venv/bin/python3,python3)

.PHONY: test test-verbose conformance address vault-address help

help:
	@echo "make test         - full Python suite (core, pipeline, recovery)"
	@echo "make test-verbose - same, verbose"
	@echo "make conformance RK=<rusty-kaspa> [E2E=<export>] [V2A=<export>] - engine conformance"
	@echo "make vault-address EXPORT=<dir> - derive the vault P2SH address"

test:
	$(PY) -m unittest discover -t . -s wallet -p "test_*.py"

test-verbose:
	$(PY) -m unittest discover -t . -s wallet -p "test_*.py" -v

vault-address:
	$(PY) wallet/derive_vault_address.py $(EXPORT) $(NETWORK)

conformance:
	@test -n "$(RK)" || { echo "usage: make conformance RK=<rusty-kaspa checkout pinned per docs/VERSIONS.md> [E2E=<proof export>] [V2A=<v2 anchor export>]"; exit 2; }
	PY=$(PY) sh wallet/conformance/run.sh $(RK) $(E2E) $(V2A)
