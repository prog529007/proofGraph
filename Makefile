.PHONY: \
	check-local \
	test check calibration-registry bootstrap-spider-universal-fixtures \
	doctor check-python-version check-verifier-v2-python-version \
	check-frozen-rounds check-lean-declarations check-portable \
	check-package-entry-points check-historical-runtime-linux \
	check-adaptive check-distributed-poc check-network-runtime \
	check-benchmarks \
	check-adaptive-linux-arm64 check-adaptive-linux-x86_64 \
	check-browser check-linux check-lean check-lean-linux check-darwin-portable \
	check-darwin-seatbelt-experimental check-darwin-v2-experimental \
	check-macos-verifier-vm-runner \
	check-linux-verifier-vm-guest-init \
	check-strace-runtime-trace \
	check-linux-v2-experimental check-linux-v2-arm64-experimental \
	check-linux-v2-live-qualification \
	check-cubic3dc-solver

VERIFIER_V2_PORTABLE_TEST_MODULES := \
	tests.test_executor_v2 \
	tests.test_verification_authority \
	tests.test_verification_authority_state_v2 \
	tests.test_verification_authority_ingestion_v2 \
	tests.test_verification_authority_controller_v2 \
	tests.test_verification_filesystem_safety_v2 \
	tests.test_verification_mode_gated_publication_v2 \
	tests.test_verification_deployment_v2 \
	tests.test_verification_deployment_review_v2 \
	tests.test_verification_environment_v2 \
	tests.test_verification_execution_v2 \
	tests.test_verification_execution_archive_v2 \
	tests.test_verification_execution_journal_v2 \
	tests.test_verification_production_coordinator_v2 \
	tests.test_verification_operational_audit_v2 \
	tests.test_verification_operational_qualification_v2 \
	tests.test_generated_gf2_dependency_audit_v2 \
	tests.test_generated_gf2_operational_corpus_v2 \
	tests.test_generated_gf2_reproduction_runner_v3 \
	tests.test_generated_gf2_successor_review_input_v2 \
	tests.test_generated_gf2_native_darwin_candidate_v2 \
	tests.test_native_darwin_executor_configuration_authoring_v2 \
	tests.test_verification_live_linux_qualification_v2 \
	tests.test_verification_native_linux_deployment_review_v2 \
	tests.test_verification_native_linux_operator_v2 \
	tests.test_verification_native_linux_runtime_closure_v2 \
	tests.test_verification_native_darwin_deployment_review_cli_v2 \
	tests.test_verification_native_darwin_qualification_hardening_v2 \
	tests.test_verification_macos_vm_operator_v2 \
	tests.test_verification_macos_vm_deployment_review_v2 \
	tests.test_verification_operator_v2 \
	tests.test_verification_production_bootstrap_v2 \
	tests.test_verification_qualification_v2 \
	tests.test_verification_runtime_v2 \
	tests.test_verification_vm_lifecycle_v2 \
	tests.test_verification_vm_qualification_v2 \
	tests.test_verification_vm_runtime_v2 \
	tests.test_verification_qualification_archive_v2 \
	tests.test_reproduction_v3 \
	tests.test_closure_v2 \
	tests.test_verifier_vm \
	tests.test_verifier_vm_enrollment_v2 \
	tests.test_verifier_vm_image_build_v2 \
	tests.test_verifier_vm_guest_init \
	tests.test_verifier_vm_protocol \
	tests.test_verifier_vm_runner

LINUX_V2_X86_64_FRAMEWORK_SMOKE_TESTS := \
	tests.test_verification_qualification_v2.VerificationQualificationV2Tests.test_complete_corpus_produces_authority_inert_retained_report \
	tests.test_verification_runtime_v2.ProductionVerifierRuntimeV2Tests.test_success_stages_private_bytes_and_returns_sealed_exact_snapshot

LINUX_V2_ARM64_FRAMEWORK_SMOKE_TESTS := \
	tests.test_verification_qualification_v2.VerificationQualificationV2Tests.test_exact_arm64_executor_uses_its_distinct_profile_and_report \
	tests.test_verification_runtime_v2.ProductionVerifierRuntimeV2Tests.test_arm64_executor_requires_its_distinct_profile_and_report

LINUX_V2_NATIVE_REGRESSION_TEST_MODULES := \
	tests.test_executor_v2 \
	tests.test_verification_native_linux_runtime_closure_v2

DARWIN_V2_DEVELOPER_DIR ?= /Applications/Xcode.app/Contents/Developer
DARWIN_V2_TEST_RUNTIME := $(DARWIN_V2_DEVELOPER_DIR)/Library/Frameworks/Python3.framework/Versions/3.9
DARWIN_V2_TEST_PYTHON := $(DARWIN_V2_TEST_RUNTIME)/Resources/Python.app/Contents/MacOS/Python

DARWIN_V2_FRAMEWORK_TEST_MODULES := \
	tests.test_executor_darwin_v2 \
	tests.test_verification_native_darwin_environment_v2 \
	tests.test_verification_native_darwin_deployment_v2 \
	tests.test_verification_native_darwin_review_workflow_v2 \
	tests.test_verification_native_darwin_qualification_v2 \
	tests.test_verification_native_darwin_qualification_hardening_v2 \
	tests.test_verification_native_darwin_execution_evidence_v2 \
	tests.test_verification_native_darwin_authority_v2 \
	tests.test_verification_native_darwin_operator_v2 \
	tests.test_verification_native_darwin_operator_cli_v2 \
	tests.test_verification_native_darwin_deployment_review_cli_v2

DARWIN_V2_ARM64_INTEGRATION_TESTS := \
	tests.test_generated_gf2_successor_review_input_v2.GeneratedGF2SuccessorReviewInputV2Tests.test_standalone_publisher_recomposes_the_exact_archive

PORTABLE_TEST_MODULES := \
	tests.test_research \
	tests.test_research_poc_contract \
	tests.test_research_campaign_loop \
	tests.test_research_components \
	tests.test_research_experiment \
	tests.test_research_experiment_controls \
	tests.test_research_experiment_campaigns \
	tests.test_research_experiment_library \
	tests.test_research_experiment_native \
	tests.test_research_experiment_lean \
	tests.test_research_experiment_gateway \
	tests.test_research_experiment_transfer \
	tests.test_research_experiment_baselines \
	tests.test_research_experiment_evidence_limits \
	tests.test_research_experiment_process \
	tests.test_research_experiment_storage \
	tests.test_research_benchmark_reliability \
	tests.test_general_discovery_benchmark \
	tests.test_leech_benchmark \
	tests.test_book_ramsey_benchmark \
	tests.test_erdos_gyarfas_benchmark \
	tests.test_vanilla_codex_control \
	tests.test_shared_codex_control \
	tests.test_control_supervisor_resume \
	tests.test_experiment_total_coloring_checker \
	tests.test_stahl_problem \
	tests.test_experiment_stahl_checker \
	tests.test_stahl_benchmark_plan \
	tests.test_stahl_benchmark_summary \
	tests.test_stahl_lrat_profile \
	tests.test_stahl_lrat_normalize \
	tests.test_research_large_evidence \
	tests.test_benchmark_pilot_2026_09_20 \
	tests.test_total_coloring_sixhour_plan \
	tests.test_guarded_proof_experiment \
	tests.test_concurrent_proof_experiment \
	tests.test_research_codex_auth_pool \
	tests.test_research_usage_limits \
	tests.test_research_network_worker_loop \
	tests.test_research_codex_reconnect \
	tests.test_research_codex_scope_retry \
	tests.test_research_deadline_synthesis \
	tests.test_research_checkpoints \
	tests.test_research_deadline_campaign \
	tests.test_research_deadline_claims \
	tests.test_research_discovery_memory \
	tests.test_research_discovery_collaboration \
	tests.test_research_proof_package \
	tests.test_research_single_stream \
	tests.test_research_adaptive_darwin.DarwinSelectionTests \
	tests.test_spider_hint_symmetry \
	tests.test_research_executor_router \
	tests.test_research_journal \
	tests.test_research_codex_executor \
	tests.test_research_resource_usage \
	tests.test_research_observer \
	tests.test_research_web_ui \
	tests.test_research_web_ui_backend \
	tests.test_research_web_ui_portfolio \
	tests.test_research_live_readiness_canary \
	tests.test_ci_verification_environment \
	tests.test_development_doctor \
	tests.test_historical_calibration_packages \
	tests.test_historical_source_boundary \
	tests.test_campaign_runtime_support \
	tests.test_campaign_observation \
	tests.test_calibration_registry \
	tests.test_future_round_replay \
	tests.test_cubic3dc_domain \
	tests.test_cubic3dc_experiment \
	tests.test_cubic3dc_optional_solver_imports \
	tests.test_cubic3dc_problem_package \
	tests.test_research_distributed_contract \
	tests.test_research_experimental_darwin_verifier \
	$(VERIFIER_V2_PORTABLE_TEST_MODULES) \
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
	tests.test_research_network_routing \
	tests.test_research_network_portability \
	tests.test_research_adaptive_linux_platform \
	tests.test_research_adaptive_linux_launcher \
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
	tests.test_research_codex_auth_pool \
	tests.test_research_codex_reconnect \
	tests.test_research_codex_scope_retry \
	tests.test_research_deadline_synthesis \
	tests.test_research_deadline_campaign \
	tests.test_research_deadline_claims \
	tests.test_research_discovery_memory \
	tests.test_research_discovery_collaboration \
	tests.test_research_proof_package \
	tests.test_research_single_stream \
	tests.test_research_experiment_procedure \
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
	tests.test_research_adaptive_linux_platform \
	tests.test_research_adaptive_linux_launcher \
	tests.test_research_networked_elastic_integration \
	tests.test_research_adaptive_node_campaign \
	tests.test_research_adaptive_node_campaign_adversarial \
	tests.test_research_adaptive_observer \
	tests.test_research_adaptive_packet \
	tests.test_research_adaptive_runtime \
	tests.test_research_adaptive_steering \
	tests.test_research_web_ui_steering \
	tests.test_research_web_ui_adaptive

test: check-python-version bootstrap-spider-universal-fixtures
	PYTHONPATH=src python3 -m unittest discover -s tests -v

check: check-python-version calibration-registry bootstrap-spider-universal-fixtures
	PYTHONPATH=src python3 -m compileall -q src tests
	PYTHONPATH=src python3 -m unittest discover -s tests -v

doctor:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --pretty

# GitHub Actions is disabled for this repository; run the hosted lanes that
# apply to this machine locally.  Like the hosted jobs, the portable lanes run
# as an ordinary user (several tests refuse root) and the native Linux adaptive
# lane runs as root under a system systemd manager, so on Linux run this target
# once as an ordinary user and once with sudo.  The network lane needs
# PROOFGRAPH_NETWORK_TEST_DSN_FILE.
check-local:
	@set -eu; \
		if [ "$$(uname -s)" = Linux ] && [ "$$(id -u)" = 0 ]; then \
			echo "root: native Linux adaptive lane only; rerun as an ordinary user for the portable lanes"; \
			case "$$(uname -m)" in \
			x86_64) PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD=1 $(MAKE) check-adaptive-linux-x86_64 ;; \
			aarch64) PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD=1 $(MAKE) check-adaptive-linux-arm64 ;; \
			*) echo "no native Linux lane for $$(uname -m)" ;; \
			esac; \
			exit 0; \
		fi; \
		$(MAKE) check-package-entry-points check-portable; \
		case "$$(uname -s)" in \
		Darwin) $(MAKE) check-darwin-portable check-adaptive-darwin ;; \
		Linux) echo "run sudo make check-local for the native Linux adaptive lane" ;; \
		esac; \
		if [ -n "$${PROOFGRAPH_NETWORK_TEST_DSN_FILE:-}" ]; then $(MAKE) check-network-runtime; \
		else echo "skipping check-network-runtime: set PROOFGRAPH_NETWORK_TEST_DSN_FILE"; fi

check-frozen-rounds:
	PYTHONPATH=src python3 -B tools/check_frozen_research_rounds.py --root .

check-lean-declarations:
	PYTHONPATH=src python3 -B tools/check_lean_projects.py \
		--root . --declarations-only

check-portable: check-python-version check-frozen-rounds check-lean-declarations
	@set -eu; \
		unresolved_temporary_parent="$${TMPDIR:-$$(pwd -P)}"; \
		temporary_parent="$$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve(strict=True))' "$$unresolved_temporary_parent")"; \
		test -d "$$temporary_parent"; \
		temporary="$$(mktemp -d "$$temporary_parent/proofgraph-portable.XXXXXX")"; \
		trap 'chmod -R u+w "$$temporary" 2>/dev/null || true; rm -rf "$$temporary"' EXIT HUP INT TERM; \
		TMPDIR="$$temporary" PYTHONPATH=src python3 -B \
			tools/proofgraph_doctor.py --require portable; \
		TMPDIR="$$temporary" PYTHONPATH=src python3 -m compileall -q \
			src tests tools; \
		TMPDIR="$$temporary" PYTHONPATH=src python3 -m unittest -v \
			$(PORTABLE_TEST_MODULES)

check-python-version:
	python3 -c 'import sys; required = (3, 14); current = sys.version_info[:2]; raise SystemExit(0 if current >= required else f"ProofGraph requires Python {required[0]}.{required[1]} or newer; found {sys.version.split()[0]}")'

# Offline checks for the current benchmark inputs, standalone control and
# convergence/evidence/deadline mechanisms. No model calls or cloud launches.
check-benchmarks: check-python-version
	PYTHONPATH=src python3 -B -m unittest -q \
		tests.test_general_discovery_benchmark \
		tests.test_antimagic_tree_benchmark \
		tests.test_leech_benchmark tests.test_book_ramsey_benchmark \
		tests.test_erdos_gyarfas_benchmark tests.test_vanilla_codex_control tests.test_shared_codex_control \
		tests.test_control_supervisor_resume \
		tests.test_shared_control_resources \
		tests.test_research_discovery_memory tests.test_research_discovery_collaboration \
		tests.test_research_proof_package tests.test_research_usage_limits \
		tests.test_research_deadline_synthesis tests.test_research_deadline_campaign \
		tests.test_research_checkpoints

check-verifier-v2-python-version:
	python3 -c 'import sys; required = (3, 14); current = sys.version_info[:2]; raise SystemExit(0 if current >= required else f"ProofGraph verifier V2 reference qualification lanes require Python {required[0]}.{required[1]} or newer; found {sys.version.split()[0]}")'

check-package-entry-points: check-python-version
	@set -eu; \
		temporary="$$(mktemp -d "$${TMPDIR:-/tmp}/proofgraph-entry-points.XXXXXX")"; \
		trap 'chmod -R u+w "$$temporary" 2>/dev/null || true; rm -rf "$$temporary"' EXIT HUP INT TERM; \
		mkdir "$$temporary/source"; \
		git ls-files --cached --others --exclude-standard -z | \
			LC_ALL=C tar --null -T - -cf - | \
			LC_ALL=C tar -xf - -C "$$temporary/source"; \
		(cd "$$temporary/source" && \
			python3 -m pip wheel --disable-pip-version-check --no-deps \
				--wheel-dir "$$temporary/wheels" .); \
		set -- "$$temporary"/wheels/proofgraph-*.whl; \
		test "$$#" -eq 1; \
		test -f "$$1"; \
		python3 -m venv "$$temporary/venv"; \
		"$$temporary/venv/bin/python" -m pip install \
			--disable-pip-version-check --no-index "$$1"; \
		for command in \
			proofgraph \
			proofgraph-adaptive \
			proofgraph-checkpoints \
			proofgraph-network \
			proofgraph-experiment \
			proofgraph-native-linux-qualification-v2 \
			proofgraph-native-linux-deployment-review-v4 \
			proofgraph-native-linux-runtime-closure-trace-v2 \
			proofgraph-native-darwin-qualification-v2 \
			proofgraph-native-darwin-deployment-review-v2 \
			proofgraph-macos-vm-qualification-v2 \
			proofgraph-macos-vm-deployment-review-v4; do \
			test -x "$$temporary/venv/bin/$$command"; \
			"$$temporary/venv/bin/$$command" --help >/dev/null; \
		done; \
		for command in create-request preflight run verify-output; do \
			"$$temporary/venv/bin/proofgraph-native-darwin-qualification-v2" \
				"$$command" --help >/dev/null; \
		done; \
		"$$temporary/venv/bin/proofgraph-native-darwin-deployment-review-v2" \
			review-output --help >/dev/null; \
		for retired in \
			proofgraph-native-linux-deployment-review-v2 \
			proofgraph-native-linux-deployment-review-v3 \
			proofgraph-native-darwin-deployment-review-v1 \
			proofgraph-macos-vm-deployment-review-v2 \
			proofgraph-macos-vm-deployment-review-v3; do \
			test ! -e "$$temporary/venv/bin/$$retired"; \
		done

ADAPTIVE_LINUX_TEST_MODULES := \
	tests.test_research_codex_worker \
	tests.test_research_adaptive_linux_platform \
	tests.test_research_adaptive_linux_launcher \
	tests.test_research_adaptive_linux_native \
	tests.test_research_adaptive_compiler_runtime \
	tests.test_research_adaptive_attempt_guard \
	tests.test_research_adaptive_local \
	tests.test_research_adaptive_runtime \
	tests.test_research_adaptive_distributed \
	tests.test_research_adaptive_steering \
	tests.test_research_adaptive_network \
	tests.test_research_distributed_recovery \
	tests.test_research_web_ui_steering

.PHONY: check-adaptive-darwin
check-adaptive-darwin: check-python-version
	PROOFGRAPH_REQUIRE_NATIVE_DARWIN_CAMPAIGN=1 PYTHONPATH=src python3 -B -m unittest -v tests.test_research_adaptive_darwin

# Explicit native profiles make a missing kernel/tool prerequisite a failure.
# PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD=1 also exercises the root scope boundary.
check-adaptive-linux-arm64: check-python-version
	PROOFGRAPH_REQUIRE_ADAPTIVE_LINUX=linux-arm64 PYTHONPATH=src python3 -B -m unittest -v $(ADAPTIVE_LINUX_TEST_MODULES)

check-adaptive-linux-x86_64: check-python-version
	PROOFGRAPH_REQUIRE_ADAPTIVE_LINUX=linux-x86_64 PYTHONPATH=src python3 -B -m unittest -v $(ADAPTIVE_LINUX_TEST_MODULES)

check-adaptive:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require linux-sandbox
	PYTHONPATH=src python3 -m compileall -q src tests tools
	node --check src/proofgraph_research/web_ui_static/app.js
	PYTHONPATH=src python3 -m unittest -v $(ADAPTIVE_TEST_MODULES)

check-network-runtime:
	PYTHONPATH=src python3 -B tools/check_network_runtime.py

check-historical-runtime-linux: check-python-version
	PYTHONPATH=src python3 -B tools/check_historical_runtime_boundary.py

check-browser:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require browser
	PROOFGRAPH_REQUIRE_BROWSER=1 PYTHONPATH=src python3 -m unittest -v \
		tests.test_research_web_ui_browser

# Prospective finite benchmark grading/transport qualification; no model calls.
.PHONY: check-wegner-benchmark
check-wegner-benchmark: check-python-version
	PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B -m unittest discover -s tests -p 'test_wegner_*.py' -v

.PHONY: check-stahl-benchmark
check-stahl-benchmark: check-python-version
	python3 -c 'import pathlib, sys; assert sys.platform == "linux" and sys.maxsize >= 2**63 - 1 and pathlib.Path("/usr/bin/gcc").is_file(), "Stahl LRAT qualification requires 64-bit Linux with GCC"'
	PYTHONPATH=src python3 -B -m unittest -v \
		tests.test_stahl_problem tests.test_experiment_stahl_checker \
		tests.test_stahl_benchmark_plan tests.test_stahl_benchmark_summary \
		tests.test_stahl_lrat_profile \
		tests.test_stahl_lrat_normalize tests.test_research_large_evidence

check-darwin-portable:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require darwin-portable
	PYTHONPATH=src python3 -c 'from tools.proofgraph_doctor import build_report; report = build_report(("darwin-portable",)); checks = {item["name"]: item for item in report["checks"]}; assert report["ok"] and not checks["linux-x86-64"]["available"] and not checks["linux-execution-mode"]["available"]'
	@status=0; PYTHONPATH=src python3 -B tools/proofgraph_doctor.py \
		--require linux-x86-64-verifier-runtime >/dev/null || status=$$?; \
		test $$status -eq 2
	PYTHONPATH=src python3 -m unittest -v tests.test_development_doctor

check-darwin-seatbelt-experimental:
	PYTHONPATH=src python3 -c 'import json; from proofgraph_research._experimental_darwin_verifier import probe_darwin_seatbelt_capabilities; report = probe_darwin_seatbelt_capabilities(); assert report.probe_completed and report.required_shadow_observations_pass; assert not report.authority_eligible and not report.production_equivalent and not report.exact_memory_limit_enforced; print(json.dumps(report.to_dict(), sort_keys=True))'
	PROOFGRAPH_RUN_DARWIN_SEATBELT_INTEGRATION=1 PYTHONPATH=src \
		python3 -m unittest -v tests.test_research_experimental_darwin_verifier

check-darwin-v2-experimental: check-verifier-v2-python-version
	test "$$(uname -s)" = Darwin
	test -x /usr/bin/sandbox-exec
	@set -eu; \
		runtime="$$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve(strict=True))' "$(DARWIN_V2_TEST_RUNTIME)")"; \
		launcher="$$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve(strict=True))' "$(DARWIN_V2_TEST_PYTHON)")"; \
		test "$$runtime" = "$(DARWIN_V2_TEST_RUNTIME)"; \
		test -d "$$runtime"; \
		test -x "$$launcher"; \
		test ! -L "$$launcher"; \
		case "$$launcher" in "$$runtime"/*) ;; *) echo "resolved Darwin V2 launcher is outside its exact runtime" >&2; exit 1 ;; esac; \
		PROOFGRAPH_RUN_DARWIN_V2_INTEGRATION=1 \
		PROOFGRAPH_DARWIN_V2_TEST_RUNTIME="$$runtime" \
		PROOFGRAPH_DARWIN_V2_TEST_PYTHON="$$launcher" \
		PYTHONPATH=src python3 -m unittest -v $(DARWIN_V2_FRAMEWORK_TEST_MODULES)
	@set -eu; if test "$$(uname -m)" = arm64; then \
		PROOFGRAPH_REQUIRE_GENERATED_GF2_DARWIN_ARM64_PUBLISHER=1 \
		PYTHONPATH=src python3 -m unittest -v \
			$(DARWIN_V2_ARM64_INTEGRATION_TESTS); \
	fi

check-macos-verifier-vm-runner:
	test "$$(uname -s)" = Darwin
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require darwin-portable
	swift build --package-path tools/macos_verifier_vm \
		-Xswiftc -strict-concurrency=complete
	swift test --package-path tools/macos_verifier_vm \
		-Xswiftc -strict-concurrency=complete
	swift build --package-path tools/macos_verifier_vm -c release \
		-Xswiftc -strict-concurrency=complete
	@set -e; \
		runner="tools/macos_verifier_vm/.build/release/proofgraph-verifier-vm"; \
		/usr/bin/codesign --force --sign - \
			--entitlements tools/macos_verifier_vm/VerifierVM.entitlements \
			"$$runner"; \
		/usr/bin/codesign --verify --strict --verbose=2 "$$runner"; \
		/usr/bin/codesign --display --entitlements - --xml "$$runner" 2>/dev/null | \
			python3 -c 'import plistlib, sys; observed = plistlib.loads(sys.stdin.buffer.read()); expected = {"com.apple.security.virtualization": True}; sys.exit(0 if observed == expected else f"unexpected runner entitlements: {observed!r}")'
	PYTHONPATH=src python3 -m unittest -v \
		tests.test_verifier_vm tests.test_verifier_vm_enrollment_v2 \
		tests.test_verifier_vm_image_build_v2 \
		tests.test_verifier_vm_guest_init \
		tests.test_verifier_vm_protocol tests.test_verifier_vm_runner \
		tests.test_verification_vm_runtime_v2 \
		tests.test_verification_vm_lifecycle_v2 \
		tests.test_verification_vm_qualification_v2 \
		tests.test_verification_macos_vm_operator_v2 \
		tests.test_verification_macos_vm_deployment_review_v2 \
		tests.test_verification_qualification_archive_v2

check-linux-verifier-vm-guest-init:
	test "$$(uname -s)" = Linux
	$(CC) -std=c11 -D_GNU_SOURCE=1 -Wall -Wextra -Werror \
		-fsyntax-only \
		tools/macos_verifier_vm/guest_init/proofgraph_verifier_vm_init.c

check-strace-runtime-trace:
	test "$$(uname -s)" = Linux
	PYTHONPATH=src python3 -c 'import subprocess; from proofgraph.verification_native_linux_runtime_closure_v2 import _parse_strace_version_output; output = subprocess.run(("strace", "--version"), check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10).stdout; print(".".join(map(str, _parse_strace_version_output(output))))'

check-linux:
	PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --require linux-sandbox
	PYTHONPATH=src python3 -m proofgraph.cli sandbox check
	PYTHONPATH=src python3 -m unittest -v $(LINUX_TEST_MODULES)

check-linux-v2-experimental: check-verifier-v2-python-version check-linux-verifier-vm-guest-init
	PYTHONPATH=src python3 -c 'from dataclasses import asdict; import json, sys; from proofgraph.executor_v2 import LocalExecutorV2; report = LocalExecutorV2.capability_report(); print(json.dumps(asdict(report), sort_keys=True)); sys.exit(not report.enforceable)'
	PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE=1 PYTHONPATH=src \
		python3 -m unittest -v $(LINUX_V2_NATIVE_REGRESSION_TEST_MODULES)
	PYTHONPATH=src python3 -m unittest -v \
		$(LINUX_V2_X86_64_FRAMEWORK_SMOKE_TESTS)

check-linux-v2-arm64-experimental: check-verifier-v2-python-version check-linux-verifier-vm-guest-init
	PYTHONPATH=src python3 -c 'from dataclasses import asdict; import json, sys; from proofgraph.executor_v2 import LocalExecutorV2Arm64; report = LocalExecutorV2Arm64.capability_report(); print(json.dumps(asdict(report), sort_keys=True)); sys.exit(not report.enforceable)'
	PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE=1 PYTHONPATH=src \
		python3 -m unittest -v $(LINUX_V2_NATIVE_REGRESSION_TEST_MODULES)
	PYTHONPATH=src python3 -m unittest -v \
		$(LINUX_V2_ARM64_FRAMEWORK_SMOKE_TESTS)

check-linux-v2-live-qualification: check-verifier-v2-python-version check-strace-runtime-trace
	test "$$(uname -s)" = Linux
	PROOFGRAPH_REQUIRE_LINUX_V2_LIVE_QUALIFICATION=1 PYTHONPATH=src \
		python3 -m unittest -v \
		tests.test_verification_live_linux_qualification_v2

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

check-distributed-poc: check-python-version
	PYTHONPATH=src python3 -m compileall -q src tests tools
	PYTHONPATH=src python3 -m unittest -v $(DISTRIBUTED_POC_TEST_MODULES)

calibration-registry:
	PYTHONPATH=src python3 -B tools/check_calibration_registry.py \
		--root . --registry calibrations/registry.json

bootstrap-spider-universal-fixtures:
	PYTHONPATH=src python3 -B tools/bootstrap_spider_universal_fixtures.py
