PYTHON ?= python3
.PHONY: all develop fixed standalone check test l6 reference
all: develop
develop:
	$(PYTHON) -B l6/develop.py
fixed: standalone
standalone:
	$(PYTHON) -B readable/port.py --standalone
check: develop standalone
	$(PYTHON) -B tests/abi_check.py
	$(PYTHON) -B l6/clean.py
reference:
	$(PYTHON) -B l6/reference.py "$(REF)"
test: reference develop
	PYTHONHASHSEED=0 $(PYTHON) -Bu l6/measure.py develop
l6: reference check
	$(PYTHON) -B l6/negative.py
	$(PYTHON) -B l6/paired.py
	$(PYTHON) -B l6/score.py
	$(PYTHON) -B tests/ownership.py
	$(PYTHON) -B l6/audit.py
