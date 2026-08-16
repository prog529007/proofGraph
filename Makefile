.PHONY: test check calibration-registry

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

check: calibration-registry
	PYTHONPATH=src python3 -m compileall -q src tests
	PYTHONPATH=src python3 -m unittest discover -s tests -v

calibration-registry:
	PYTHONPATH=src python3 -B tools/check_calibration_registry.py \
		--root . --registry calibrations/registry.json
