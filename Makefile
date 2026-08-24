.PHONY: \
	test check calibration-registry bootstrap-spider-universal-fixtures \
	doctor check-frozen-rounds check-lean-declarations check-portable \
	check-browser check-linux check-lean calibration-image \
	calibration-registry-container check-calibration-exact \
	check-calibration-container

CALIBRATION_IMAGE := proofgraph-calibration-exact:ubuntu-26.04-python-3.14.4-lean-4.32.2-v1

PORTABLE_TEST_MODULES := \
	tests.test_research \
	tests.test_research_poc_contract \
	tests.test_research_campaign_loop \
	tests.test_research_components \
	tests.test_research_executor_router \
	tests.test_research_journal \
	tests.test_research_codex_executor \
	tests.test_research_resource_usage \
	tests.test_research_observer \
	tests.test_research_web_ui \
	tests.test_research_web_ui_backend \
	tests.test_development_doctor \
	tests.test_future_round_replay \
	tests.test_spider_end_to_end_wire \
	tests.test_spider_end_to_end_components \
	tests.test_spider_end_to_end_codex \
	tests.test_spider_end_to_end_executor \
	tests.test_spider_end_to_end_fakes \
	tests.test_spider_end_to_end_audit \
	tests.test_spider_end_to_end_search \
	tests.test_spider_end_to_end_runtime

LINUX_TEST_MODULES := \
	tests.test_executor_sandbox \
	tests.test_live_runtime_support \
	tests.test_research_codex_worker \
	tests.test_spider_end_to_end_smoke

LEAN_TEST_MODULES := \
	tests.test_graph_c5_lean_workflow \
	tests.test_graph_pack_lean \
	tests.test_graph_pack_ramsey_lean \
	tests.test_graph_pack_spider_lean \
	tests.test_graph_pack_spider_positive_lean \
	tests.test_graph_pack_spider_sat_lean \
	tests.test_sat_lrat_lean \
	tests.test_spider_end_to_end_lean \
	tests.test_spider_four_twos_lean \
	tests.test_spider_lean_role_runtime \
	tests.test_spider_universal_lean

CALIBRATION_EXACT_TEST_MODULES := \
	tests.test_calibration_registry \
	tests.test_generated_gf2_campaign_package \
	tests.test_php54_sat_lrat_campaign_package \
	tests.test_ramsey_r33_lock \
	tests.test_spider_s2x6_discovery_package

test: bootstrap-spider-universal-fixtures
	PYTHONPATH=src python3 -m unittest discover -s tests -v

check: calibration-registry bootstrap-spider-universal-fixtures
	PYTHONPATH=src python3 -m compileall -q src tests
	PYTHONPATH=src python3 -m unittest discover -s tests -v

doctor:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --pretty

check-frozen-rounds:
	PYTHONPATH=src python3 -B tools/check_frozen_research_rounds.py --root .

check-lean-declarations:
	PYTHONPATH=src python3 -B tools/check_lean_projects.py \
		--root . --declarations-only

check-portable: check-frozen-rounds check-lean-declarations
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require portable
	PYTHONPATH=src python3 -m compileall -q src tests tools
	PYTHONPATH=src python3 -m unittest -v $(PORTABLE_TEST_MODULES)

check-browser:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require browser
	PROOFGRAPH_REQUIRE_BROWSER=1 PYTHONPATH=src python3 -m unittest -v \
		tests.test_research_web_ui_browser

check-linux:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require linux-sandbox
	PYTHONPATH=src python3 -m proofgraph.cli sandbox check
	PYTHONPATH=src python3 -m unittest -v $(LINUX_TEST_MODULES)

check-lean: bootstrap-spider-universal-fixtures
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require lean
	PYTHONPATH=src python3 -B tools/check_lean_projects.py --root .
	PYTHONPATH=src python3 -m unittest -v $(LEAN_TEST_MODULES)

calibration-registry:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py \
		--require calibration-exact
	PYTHONPATH=src python3 -B tools/check_calibration_registry.py \
		--root . --registry calibrations/registry.json

check-calibration-exact: calibration-registry
	PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B -m unittest -v \
		$(CALIBRATION_EXACT_TEST_MODULES)

calibration-image:
	docker build --platform linux/amd64 \
		--tag $(CALIBRATION_IMAGE) tools/calibration

calibration-registry-container: calibration-image
	docker run --rm --platform linux/amd64 --network none --read-only \
		--cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /tmp:rw,nosuid,nodev,size=1g \
		--mount type=bind,source="$(CURDIR)",target=/workspace,readonly \
		$(CALIBRATION_IMAGE) /bin/sh -ec \
		'python3 -B tools/proofgraph_doctor.py --require calibration-exact && \
		 python3 -B tools/check_calibration_registry.py \
		 --root . --registry calibrations/registry.json'

check-calibration-container: calibration-image
	docker run --rm --platform linux/amd64 --network none --read-only \
		--cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /tmp:rw,nosuid,nodev,size=1g \
		--mount type=bind,source="$(CURDIR)",target=/workspace,readonly \
		$(CALIBRATION_IMAGE) /bin/sh -ec \
		'python3 -B tools/proofgraph_doctor.py --require calibration-exact && \
		 python3 -B tools/check_calibration_registry.py \
		 --root . --registry calibrations/registry.json && \
		 python3 -B -m unittest -v $(CALIBRATION_EXACT_TEST_MODULES)'

bootstrap-spider-universal-fixtures:
	PYTHONPATH=src python3 -B tools/bootstrap_spider_universal_fixtures.py
