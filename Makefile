PYTHON ?= python3
.PHONY: verify smoke experiments clean
verify:
	$(PYTHON) tools/build.py
smoke: verify
	$(PYTHON) tools/lab.py smoke
experiments:
	$(PYTHON) tools/lab.py experiments
clean:
	$(PYTHON) -c "import shutil; shutil.rmtree('dist', ignore_errors=True)"
