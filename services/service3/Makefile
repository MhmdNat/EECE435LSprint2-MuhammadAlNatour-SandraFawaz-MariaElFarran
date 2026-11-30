# Service 3 (Incident Management) - EECE 435L Sprint 2, Req 1.
# Override the tools to use a virtualenv, e.g. on Windows:
#   mingw32-make test PYTHON=../../.venv/Scripts/python.exe PYB=../../.venv/Scripts/pyb.exe
PYTHON ?= python
PYB    ?= pyb
IMAGE  ?= secnet/service3
PORT   ?= 5003
ENV_FILE := $(wildcard ../../.env)

.PHONY: install build test coverage profile docker-build docker-run clean package

# install: runtime + dev/build dependencies (root requirements-dev.txt includes the runtime ones)
install:
	"$(PYTHON)" -m pip install -r ../../requirements-dev.txt

# build: full PyBuilder build (clean, pytest with coverage, publish to target/)
build:
	"$(PYB)"

# test: run the pytest suite verbosely
test:
	"$(PYTHON)" -m pytest -v

# coverage: pytest with terminal (missing lines) and HTML coverage reports in htmlcov/
coverage:
	"$(PYTHON)" -m pytest --cov=. --cov-report=term-missing --cov-report=html

# profile: run the Req 4 workload in every mode into profiling/results/$(PHASE) (PHASE=before|after)
# Use the same ARGS (N/seed) for before and after, e.g. make profile PHASE=after ARGS="--n 1000 --seed 435"
PHASE ?= before
ARGS  ?=
profile:
	"$(PYTHON)" profiling/workload.py --mode plain   --out profiling/results/$(PHASE) $(ARGS)
	"$(PYTHON)" profiling/workload.py --mode cprofile --out profiling/results/$(PHASE) $(ARGS)
	"$(PYTHON)" profiling/workload.py --mode line    --out profiling/results/$(PHASE) $(ARGS)
	"$(PYTHON)" profiling/workload.py --mode memory  --out profiling/results/$(PHASE) $(ARGS)

# docker-build: build the service image (context = repo root so services/shared is included)
docker-build:
	docker build -f Dockerfile -t $(IMAGE) ../..

# docker-run: run the image on port 5003, loading secrets from ../../.env when present
docker-run:
	docker run --rm -p $(PORT):5003 $(if $(ENV_FILE),--env-file $(ENV_FILE)) $(IMAGE)

# clean: remove build output, coverage data and caches
clean:
	"$(PYTHON)" -c "import shutil,pathlib; [shutil.rmtree(p, ignore_errors=True) for p in ['target','htmlcov','.pytest_cache','.coverage']]; pathlib.Path('.coverage').unlink(missing_ok=True)"

# package: build the distributable (sdist) into target/dist via PyBuilder
package:
	"$(PYB)" clean run_pytest publish
