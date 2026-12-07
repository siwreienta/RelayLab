PYTHON ?= python3
.PHONY: verify smoke clean
verify:
	$(PYTHON) tools/build.py
smoke: verify
	$(PYTHON) tools/lab.py smoke
clean:
	$(PYTHON) -c "import shutil; shutil.rmtree('dist', ignore_errors=True)"
