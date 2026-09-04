.PHONY: \
	test check calibration-registry bootstrap-spider-universal-fixtures \
	doctor check-frozen-rounds check-lean-declarations check-portable \
	check-adaptive check-browser check-linux check-lean check-lean-linux \
	check-cubic3dc-solver check-distributed-poc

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
	tests.test_research_web_ui_portfolio \
	tests.test_research_live_readiness_canary \
	tests.test_development_doctor \
	tests.test_future_round_replay \
	tests.test_cubic3dc_domain \
	tests.test_cubic3dc_experiment \
	tests.test_cubic3dc_optional_solver_imports \
	tests.test_cubic3dc_problem_package \
	tests.test_research_distributed_contract \
	tests.test_research_distributed_collaboration \
	tests.test_research_distributed_control \
	tests.test_research_distributed_control_durable \
	tests.test_research_distributed_enrollment \
	tests.test_research_distributed_controlled_claim \
	tests.test_research_distributed_campaign_fleet \
	tests.test_research_distributed_archive \
	tests.test_research_distributed_faults \
	tests.test_research_distributed_http \
	tests.test_research_distributed_http_control \
	tests.test_research_distributed_static \
	tests.test_research_distributed_portfolio \
	tests.test_research_distributed_activity \
	tests.test_research_distributed_process_smoke \
	tests.test_research_distributed_portfolio_process \
	tests.test_research_distributed_runtime \
	tests.test_research_distributed_recovery \
	tests.test_research_adaptive_network \
	tests.test_research_networked_elastic_integration \
	tests.test_research_adaptive_steering \
	tests.test_research_web_ui_steering \
	tests.test_research_distributed_wire \
	tests.test_research_distributed_worker \
	tests.test_research_experimental_fleet_projection \
	tests.test_research_experimental_sqlite_broker \
	tests.test_research_runtime_activity \
	tests.test_research_schema_cache \
	tests.test_s3_storage \
	tests.test_research_strategy \
	tests.test_problem_tournament \
	tests.test_target_pilot_certificates \
	tests.test_total_coloring_onboarding \
	tests.test_total_coloring_live_launch_permit \
	tests.test_total_coloring_local_extensions \
	tests.test_total_coloring_synthesis \
	tests.test_total_coloring_theorem_scale_plan \
	tests.test_total_coloring_theorem_scale_corpus \
	tests.test_total_coloring_theorem_scale_runner \
	tests.test_total_coloring_theorem_scale_distributed \
	tests.test_total_coloring_theorem_scale_archive \
	tests.test_total_coloring_theorem_scale_review \
	tests.test_total_coloring_campaign \
	tests.test_total_coloring_distributed_failure \
	tests.test_total_coloring_distributed_archive \
	tests.test_spider_exact_batch_adapter \
	tests.test_spider_exact_batch_distributed_transport \
	tests.test_spider_exact_batch_codex \
	tests.test_spider_exact_batch_package \
	tests.test_spider_exact_batch_wire_seed \
	tests.test_spider_end_to_end_wire \
	tests.test_spider_end_to_end_components \
	tests.test_spider_end_to_end_codex \
	tests.test_spider_end_to_end_executor \
	tests.test_spider_end_to_end_fakes \
	tests.test_spider_end_to_end_audit \
	tests.test_spider_end_to_end_search \
	tests.test_spider_end_to_end_runtime \
	tests.test_spider_v5_codex \
	tests.test_spider_v5_components \
	tests.test_spider_v5_sources \
	tests.test_spider_v5_wire

LINUX_TEST_MODULES := \
	tests.test_executor_sandbox \
	tests.test_live_runtime_support \
	tests.test_research_adaptive_attempt_guard \
	tests.test_research_adaptive_compiler_runtime \
	tests.test_research_adaptive_local \
	tests.test_research_codex_worker \
	tests.test_spider_end_to_end_smoke \
	tests.test_spider_v5_full \
	tests.test_spider_v5_launch \
	tests.test_spider_v5_multimodule_lean

RAMSEY_PERFORMANCE_TESTS := \
	tests.test_ramsey_r33_calibration.RamseyWireModelTests \
	tests.test_ramsey_r33_calibration.RamseySemanticsAndCNFTests \
	tests.test_ramsey_r33_calibration.RamseyCanonicalizationDifferentialTests \
	tests.test_ramsey_r33_calibration.RamseyCoverageTests \
	tests.test_ramsey_r33_calibration.RamseyBoundaryTests \
	tests.test_ramsey_r33_calibration.RamseyHistoricalPackageLockTests.test_existing_c5_package_bytes_remain_frozen

LEAN_TEST_MODULES := \
	tests.test_graph_c5_lean_workflow \
	tests.test_graph_pack_lean \
	tests.test_graph_pack_ramsey_lean \
	tests.test_graph_pack_spider_lean \
	tests.test_graph_pack_spider_positive_lean \
	tests.test_graph_pack_spider_sat_lean \
	$(RAMSEY_PERFORMANCE_TESTS) \
	tests.test_sat_lrat_lean \
	tests.test_cubic3dc_lean \
	tests.test_total_coloring_positive_lean \
	tests.test_spider_exact_batch_component_execution \
	tests.test_spider_exact_batch_lean \
	tests.test_spider_end_to_end_lean \
	tests.test_spider_four_twos_lean \
	tests.test_spider_lean_role_runtime \
	tests.test_spider_universal_lean

LEAN_LINUX_TEST_MODULES := \
	tests.test_cubic3dc_research_launch \
	tests.test_spider_exact_batch_launch

CUBIC3DC_SOLVER_TEST_MODULES := \
	tests.test_cubic3dc_research_adapter \
	tests.test_cubic3dc_research_codex \
	tests.test_cubic3dc_research_components \
	tests.test_cubic3dc_research_composed \
	tests.test_cubic3dc_research_executor \
	tests.test_cubic3dc_research_lean \
	tests.test_cubic3dc_search

DISTRIBUTED_POC_TEST_MODULES := \
	tests.test_research_distributed_contract \
	tests.test_research_distributed_wire \
	tests.test_research_distributed_runtime \
	tests.test_research_distributed_recovery \
	tests.test_research_distributed_collaboration \
	tests.test_research_distributed_control \
	tests.test_research_distributed_control_durable \
	tests.test_research_distributed_enrollment \
	tests.test_research_distributed_controlled_claim \
	tests.test_research_distributed_campaign_fleet \
	tests.test_research_distributed_archive \
	tests.test_research_experimental_sqlite_broker \
	tests.test_research_distributed_http \
	tests.test_research_distributed_http_control \
	tests.test_research_distributed_static \
	tests.test_research_distributed_portfolio \
	tests.test_research_distributed_activity \
	tests.test_research_distributed_worker \
	tests.test_research_distributed_process_smoke \
	tests.test_research_distributed_portfolio_process \
	tests.test_research_distributed_faults \
	tests.test_research_experimental_fleet_projection \
	tests.test_research_adaptive_network \
	tests.test_research_networked_elastic_integration \
	tests.test_research_adaptive_steering \
	tests.test_research_web_ui_steering \
	tests.test_s3_storage \
	tests.test_spider_exact_batch_distributed_transport \
	tests.test_spider_exact_batch_distributed_launch \
	tests.test_research_web_ui \
	tests.test_research_web_ui_portfolio \
	tests.test_research_live_readiness_canary \
	tests.test_research_single_vm_launch \
	tests.test_research_single_vm_processes \
	tests.test_target_pilot_certificates \
	tests.test_total_coloring_onboarding \
	tests.test_total_coloring_live_launch_permit \
	tests.test_total_coloring_local_extensions \
	tests.test_total_coloring_synthesis \
	tests.test_total_coloring_theorem_scale_plan \
	tests.test_total_coloring_theorem_scale_corpus \
	tests.test_total_coloring_theorem_scale_runner \
	tests.test_total_coloring_theorem_scale_distributed \
	tests.test_total_coloring_theorem_scale_archive \
	tests.test_total_coloring_theorem_scale_review \
	tests.test_total_coloring_campaign \
	tests.test_total_coloring_distributed_campaign \
	tests.test_total_coloring_distributed_failure \
	tests.test_total_coloring_distributed_archive

ADAPTIVE_TEST_MODULES := \
	tests.test_research_adaptive \
	tests.test_research_adaptive_archive \
	tests.test_research_adaptive_attempt_guard \
	tests.test_research_adaptive_codex \
	tests.test_research_adaptive_codex_worker \
	tests.test_research_adaptive_compiler_runtime \
	tests.test_research_adaptive_distributed \
	tests.test_research_adaptive_end_to_end \
	tests.test_research_adaptive_local \
	tests.test_research_adaptive_network \
	tests.test_research_networked_elastic_integration \
	tests.test_research_adaptive_node_campaign \
	tests.test_research_adaptive_node_campaign_adversarial \
	tests.test_research_adaptive_observer \
	tests.test_research_adaptive_packet \
	tests.test_research_adaptive_runtime \
	tests.test_research_adaptive_steering \
	tests.test_research_web_ui_steering \
	tests.test_research_web_ui_adaptive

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

check-adaptive:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require linux-sandbox
	PYTHONPATH=src python3 -m compileall -q src tests tools
	node --check src/proofgraph_research/web_ui_static/app.js
	PYTHONPATH=src python3 -m unittest -v $(ADAPTIVE_TEST_MODULES)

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

check-lean-linux:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require linux-sandbox
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require lean
	PYTHONPATH=src python3 -m unittest -v $(LEAN_LINUX_TEST_MODULES)

check-cubic3dc-solver:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require linux-sandbox
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require lean
	PYTHONPATH=src python3 -m unittest -v $(CUBIC3DC_SOLVER_TEST_MODULES)

check-distributed-poc:
	PYTHONPATH=src python3 -m compileall -q src tests tools
	PYTHONPATH=src python3 -m unittest -v $(DISTRIBUTED_POC_TEST_MODULES)

calibration-registry:
	PYTHONPATH=src python3 -B tools/check_calibration_registry.py \
		--root . --registry calibrations/registry.json

bootstrap-spider-universal-fixtures:
	PYTHONPATH=src python3 -B tools/bootstrap_spider_universal_fixtures.py
