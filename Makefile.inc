SHELL := /bin/bash -l
export SHELL

VENV := ./vtmp/
export VENV

# lowest installed python3 >= 3.11 (pyproject requires-python)
MIN_PYTHON_VERSION := $(shell ls /usr/bin/python3.[0-9]* 2>/dev/null | grep -E 'python3\.[0-9]+$$' | sort -V | awk -F. '$$NF >= 11 {print; exit}' | xargs -r basename)
export MIN_PYTHON_VERSION

COMMON_VENV := rm -rf $(VENV); \
	$(MIN_PYTHON_VERSION) -m venv $(VENV); \
	source ./$(VENV)/bin/activate;

PIP_INSTALL := pip3 -q \
	--require-virtualenv \
	--disable-pip-version-check \
	--no-color install --no-cache-dir

# package version, single source: whoisdomain/version.py
PKG_VERSION := $(shell grep -oE '[0-9]+\.[0-9]{8}\.[0-9]+' whoisdomain/version.py)
export PKG_VERSION

# ==========================================
# Code formatting and checks
# same scope and tool versions as .github/workflows/lint.yml
PY_FILES := whoisdomain/
RUFF_VERSION := 0.17.8
MYPY_VERSION := 2.5.0
