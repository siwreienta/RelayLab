PYTHON ?= python3
.PHONY: verify smoke negative clean
verify:
	$(PYTHON) tools/build.py
smoke: verify
	$(PYTHON) tools/lab.py smoke
negative:
	$(PYTHON) tools/lab.py negative
clean:
	$(PYTHON) -c "import shutil; shutil.rmtree('dist', ignore_errors=True)"
