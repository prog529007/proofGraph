.PHONY: test check calibration-registry bootstrap-spider-universal-fixtures

test: bootstrap-spider-universal-fixtures
	PYTHONPATH=src python3 -m unittest discover -s tests -v

check: calibration-registry bootstrap-spider-universal-fixtures
	PYTHONPATH=src python3 -m compileall -q src tests
	PYTHONPATH=src python3 -m unittest discover -s tests -v

calibration-registry:
	PYTHONPATH=src python3 -B tools/check_calibration_registry.py \
		--root . --registry calibrations/registry.json

bootstrap-spider-universal-fixtures:
	PYTHONPATH=src python3 -B tools/bootstrap_spider_universal_fixtures.py
