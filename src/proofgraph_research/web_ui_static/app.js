(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const POLL_MS = 1800;
  const MAX_TIMELINE_EVENTS = 180;
  const MAX_EVENT_PAGES_PER_REFRESH = 8;
  const MIN_GRAPH_SCALE = 0.04;
  const MAX_GRAPH_SCALE = 20;
  const PAN_THRESHOLD_PX = 3;
  const CONTROL_REQUEST_PROFILE = "proofgraph.research.web-ui-control-request/1";
  const STEERING_REQUEST_PROFILE = "proofgraph.research.web-ui-steering-request/1";
  const LEAN_CHECK_ACTION_KINDS = new Set([
    "check-cubic3dc-lean-assembly",
    "check-cubic3dc-lean-leaf",
    "lean-check-four-twos",
    "lean-check-four-twos-v5-module"
  ]);
  const digestPattern = /^sha256:[0-9a-f]{64}$/;

  const dom = Object.fromEntries([
    "active-node", "artifact-preview", "blocker-count", "blocker-list",
    "campaign-digest", "campaign-select", "checker-summary", "clear-filters", "close-inspector",
    "connection-status", "copy-preview", "cursor-value", "dossier-content",
    "control-audits", "control-feedback", "control-operator", "control-pause-resume",
    "control-priority", "control-set-priority", "control-state", "control-token",
    "control-workers",
    "collaboration-hosts", "collaboration-recovery", "collaboration-recovery-detail",
    "collaboration-recovery-state", "collaboration-state",
    "dossier-panel", "execution-lane", "filter-search", "filter-status",
    "filter-type", "fit-graph", "frontier-count", "frontier-list",
    "frontier-eyebrow", "frontier-heading", "frontier-toggle-detail",
    "frontier-toggle-label",
    "fleet-activity-summary", "fleet-consumers", "fleet-state", "fleet-summary",
    "fleet-topology", "fleet-topology-links", "fleet-topology-nodes", "fleet-work-list",
    "graph-camera", "graph-edges", "graph-empty", "graph-empty-detail",
    "graph-empty-heading", "graph-eyebrow", "graph-heading", "graph-legend", "graph-mode",
    "graph-mode-evidence", "graph-mode-exploration", "graph-nodes",
    "graph-viewport", "inspector-heading", "inspector-kicker",
    "lifecycle-badge", "lifecycle-detail", "load-error",
    "load-error-message", "node-detail", "proof-graph", "refresh-button",
    "research-readiness-badge", "research-readiness-detail",
    "resource-meters", "resource-mini", "retry-button", "show-unselected",
    "steering-audits", "steering-authenticate", "steering-control",
    "steering-defer", "steering-feedback", "steering-priority",
    "steering-rationale", "steering-release", "steering-set-priority",
    "steering-state", "steering-target",
    "toast", "ui-mode-label", "zoom-in", "zoom-out"
  ].map((id) => [id, document.getElementById(id)]));

  const state = {
    snapshot: null,
    adaptive: null,
    runWindow: null,
    portfolio: null,
    selectedCampaign: null,
    activity: null,
    control: null,
    controlBusy: false,
    controlFeedback: "",
    collaboration: null,
    steeringConfig: null,
    steering: null,
    steeringBusy: false,
    steeringFeedback: "",
    fleet: null,
    events: [],
    eventCursor: 0,
    selected: null,
    graphMode: "evidence",
    graphModeInitialized: false,
    filterMode: "",
    graphById: new Map(),
    graphKey: null,
    previewRequest: 0,
    previewText: "",
    polling: false,
    refreshGeneration: 0,
    refreshQueued: false,
    stopped: false,
    hashApplied: false,
    camera: { scale: 1, x: 0, y: 0, userAdjusted: false },
    drag: null,
    graphExtent: "",
    suppressGraphClickUntil: 0
  };

  function apiPath(path, campaign = state.selectedCampaign) {
    if (!campaign) return path;
    const target = new URL(path, location.origin);
    target.searchParams.set("campaign", campaign);
    return `${target.pathname}${target.search}`;
  }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function svgElement(tag, attributes = {}) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attributes).forEach(([name, value]) => {
      node.setAttribute(name, String(value));
    });
    return node;
  }

  function shortDigest(value, length = 12) {
    if (typeof value !== "string") return "—";
    if (!digestPattern.test(value)) return value;
    return `${value.slice(7, 7 + length)}…`;
  }

  function humanBytes(value) {
    const amount = Number(value || 0);
    if (amount < 1024) return `${amount} B`;
    if (amount < 1024 ** 2) return `${(amount / 1024).toFixed(1)} KiB`;
    if (amount < 1024 ** 3) return `${(amount / 1024 ** 2).toFixed(1)} MiB`;
    return `${(amount / 1024 ** 3).toFixed(2)} GiB`;
  }

  function humanDuration(milliseconds) {
    const value = Number(milliseconds || 0);
    if (value < 1000) return `${value} ms`;
    if (value < 60000) return `${(value / 1000).toFixed(1)} s`;
    if (value < 3600000) return `${(value / 60000).toFixed(1)} min`;
    return `${(value / 3600000).toFixed(1)} h`;
  }

  function formatTimestamp(unixMilliseconds) {
    const value = Number(unixMilliseconds);
    if (!Number.isSafeInteger(value) || value < 0 || value > 8640000000000000) return "—";
    return new Date(value).toISOString();
  }

  function titleCase(value) {
    return String(value || "unknown")
      .replace(/[_-]+/g, " ")
      .replace(/\b\w/g, (letter) => letter.toUpperCase());
  }

  function actionLabel(action) {
    if (!action) return "Unknown action";
    const detailed = action.strategy_id || action.node_id || action.action_kind;
    return titleCase(detailed).replace(/\s+V\d+$/i, "");
  }

  function compactArtifactKind(value) {
    const leaf = String(value || "Artifact").split("/").pop().replace(/@\d+$/, "");
    return leaf
      .replace(/^Cubic3DC/, "3DC ")
      .replace(/([a-z])([A-Z])/g, "$1 $2")
      .replace(/\s+/g, " ")
      .trim() || "Artifact";
  }

  function artifactLabel(artifact) {
    return compactArtifactKind(artifact && artifact.kind);
  }

  function artifactSubtitle(artifact) {
    const provenance = artifact && artifact.provenance;
    if (!provenance || typeof provenance !== "object" || Array.isArray(provenance)) return "";
    const parts = [];
    if (typeof provenance.stage === "string" && provenance.stage) parts.push(provenance.stage);
    if (typeof provenance.role === "string" && provenance.role) parts.push(provenance.role);
    if (Number.isInteger(provenance.house_of_graphs_id)) parts.push(`HoG ${provenance.house_of_graphs_id}`);
    return parts.join(" · ");
  }

  function artifactProvenanceEntries(value) {
    const provenance = value && value.provenance;
    if (!provenance || typeof provenance !== "object" || Array.isArray(provenance)) return [];
    const preferred = [
      "stage", "role", "source", "house_of_graphs_id",
      "action_digest", "plan_payload_digest"
    ];
    return preferred
      .filter((key) => Object.hasOwn(provenance, key))
      .map((key) => [key, provenance[key]])
      .filter(([, item]) => item === null || ["string", "number", "boolean"].includes(typeof item));
  }

  function artifactParentLinks(artifacts) {
    const ids = new Set((artifacts || []).map((artifact) => artifact.artifact_digest));
    const links = [];
    (artifacts || []).forEach((artifact) => {
      (artifact.parent_artifact_digests || []).forEach((parentDigest) => {
        if (ids.has(parentDigest)) links.push([parentDigest, artifact.artifact_digest]);
      });
    });
    return links;
  }

  function claimLabel(claim) {
    const kind = String(claim && claim.kind || "Claim");
    if (!kind.startsWith("lemma_obligation:")) return kind;
    const summary = kind.slice(kind.indexOf(":") + 1).trim();
    const lower = summary.toLowerCase();
    if (lower.includes("exceptional fourtwos cases")) return `Finite handoff · ${summary}`;
    if (lower.includes("reduce to four parity leaves")) return `Stable range · ${summary}`;
    const parity = summary.includes("2*k+1") ? "Odd" : summary.includes("2*k") ? "Even" : "";
    const subject = lower.includes("vertex labels")
      ? "labels"
      : lower.includes("edge differences") ? "differences" : "obligation";
    return parity ? `${parity} ${subject} · ${summary}` : summary;
  }

  function isLeanCheckAssessment(assessment, actions) {
    const action = actions.get(assessment.action_digest);
    return Boolean(action && LEAN_CHECK_ACTION_KINDS.has(action.action_kind));
  }

  function leanAssessmentVerdict(assessment, checks) {
    if (!assessment || !assessment.check_result_digest) return null;
    const check = checks.get(assessment.check_result_digest);
    if (!check) return null;
    if (check.verdict === "valid_candidate") return "pass";
    const reasons = check.reason_codes || [];
    const diagnostic = String(assessment.diagnostic || "");
    if (
      reasons.some((reason) => /compile[-_ ]?error/i.test(String(reason)))
      || /compile[-_ ]?error|compil(?:e|ation) failed/i.test(diagnostic)
    ) return "compile error";
    return titleCase(check.verdict);
  }

  function latestAssessmentsBySubject(assessments, actions, predicate = () => true) {
    const latest = new Map();
    (assessments || []).forEach((assessment) => {
      if (!predicate(assessment)) return;
      const action = actions.get(assessment.action_digest);
      const ordinal = action ? action.decision_ordinal : -1;
      const prior = latest.get(assessment.subject_claim_digest);
      if (!prior || ordinal >= prior.ordinal) {
        latest.set(assessment.subject_claim_digest, { assessment, ordinal });
      }
    });
    return latest;
  }

  function latestRootResearchReadiness(snapshot) {
    const actions = new Map(
      (snapshot.actions || []).map((action) => [action.action_digest, action]),
    );
    const latest = latestAssessmentsBySubject(snapshot.assessments, actions)
      .get(snapshot.root_question_digest)?.assessment || null;
    if (!latest) {
      return {
        assessment: null,
        label: "Not assessed",
        tone: "neutral",
        detail: "No root-level research assessment has been recorded yet."
      };
    }
    let label = titleCase(latest.kind);
    let tone = "neutral";
    if (latest.kind === "ready_for_certification") {
      label = "Ready for certification";
      tone = "valid";
    } else if (["rejected", "refuted_by_checked_counterexample"].includes(latest.kind)) {
      label = "Blocked";
      tone = "invalid";
    } else if (latest.kind === "inconclusive") {
      label = "Blocked / inconclusive";
      tone = "warning";
    }
    const action = actions.get(latest.action_digest);
    return {
      assessment: latest,
      label,
      tone,
      detail: latest.diagnostic || (action ? actionLabel(action) : shortDigest(latest.assessment_digest, 18))
    };
  }

  function actionForEvent(event, actions) {
    const digest = Array.isArray(event && event.action_digests)
      ? event.action_digests[0]
      : null;
    return digest ? actions.get(digest) || null : null;
  }

  function terminalPollingComplete(snapshot, eventCursor, fleet, adaptive, collaboration) {
    const snapshotCursor = snapshot?.cursor;
    const adaptiveComplete = !adaptive
      || adaptive.state === "unconfigured"
      || adaptive.polling_complete === true;
    const collaborationComplete = !collaboration
      || collaboration.state === "unconfigured"
      || collaboration.polling_complete === true;
    return snapshot?.lifecycle_status === "terminal"
      && Number.isSafeInteger(snapshotCursor)
      && snapshotCursor >= 0
      && Number.isSafeInteger(eventCursor)
      && eventCursor >= snapshotCursor
      && (!fleet || fleet.polling_complete === true)
      && adaptiveComplete
      && collaborationComplete;
  }

  function replace(node, ...children) {
    node.replaceChildren(...children.filter(Boolean));
  }

  function showToast(message) {
    dom.toast.textContent = message;
    dom.toast.classList.add("visible");
    window.setTimeout(() => dom.toast.classList.remove("visible"), 1700);
  }

  function setConnection(mode, label) {
    dom["connection-status"].dataset.state = mode;
    const target = dom["connection-status"].querySelector(".connection-label");
    if (target) target.textContent = label;
  }

  async function requestJson(path, campaign = state.selectedCampaign) {
    const response = await fetch(apiPath(path, campaign), {
      method: "GET",
      cache: "no-store",
      headers: { Accept: "application/json" }
    });
    let value;
    try {
      value = await response.json();
    } catch (_error) {
      throw new Error(`HTTP ${response.status}: invalid JSON response`);
    }
    if (!response.ok) {
      const message = value && value.error && value.error.message;
      throw new Error(message || `HTTP ${response.status}`);
    }
    return value;
  }

  async function fetchEventPages(after, campaign = state.selectedCampaign) {
    let events = [];
    let cursor = after;
    for (let pageNumber = 0; pageNumber < MAX_EVENT_PAGES_PER_REFRESH; pageNumber += 1) {
      const page = await requestJson(
        `/api/v1/events?after=${cursor}&limit=500`,
        campaign,
      );
      if (!Array.isArray(page.events) || !Number.isSafeInteger(page.next_cursor)
          || page.next_cursor < cursor || (page.has_more && page.next_cursor === cursor)) {
        throw new Error("event page is malformed");
      }
      events = [...events, ...page.events].slice(-MAX_TIMELINE_EVENTS);
      cursor = page.next_cursor;
      if (!page.has_more) break;
    }
    return { events, cursor };
  }

  async function refresh({ initial = false, force = false } = {}) {
    if (state.stopped || (document.hidden && !force)) return;
    if (state.polling) {
      if (force) state.refreshQueued = true;
      return;
    }
    state.polling = true;
    const generation = state.refreshGeneration;
    const requestedCampaign = state.selectedCampaign;
    if (initial) setConnection("connecting", "Connecting");
    try {
      const [liveView, eventResult] = await Promise.all([
        requestJson("/api/v1/live-view", requestedCampaign),
        fetchEventPages(state.eventCursor, requestedCampaign)
      ]);
      if (
        generation !== state.refreshGeneration
        || requestedCampaign !== state.selectedCampaign
      ) {
        state.refreshQueued = true;
        return;
      }
      const snapshot = liveView.snapshot;
      const adaptive = liveView.adaptive || {
        configured: false,
        polling_complete: true,
        state: "unconfigured"
      };
      const runWindow = liveView.run_window || {
        configured: false,
        state: "unconfigured"
      };
      const activity = liveView.activity;
      const fleet = liveView.fleet;
      const control = liveView.control;
      const collaboration = liveView.collaboration || {
        configured: false,
        state: "unconfigured"
      };
      const steeringConfig = liveView.steering || {
        configured: false,
        state: "unconfigured"
      };
      const portfolio = liveView.portfolio;
      if (!snapshot || !activity || !fleet || !control || !portfolio || liveView.campaign_digest !== snapshot.campaign_digest) {
        throw new Error("live campaign view is malformed");
      }
      state.snapshot = snapshot;
      state.adaptive = adaptive;
      state.runWindow = runWindow;
      state.portfolio = portfolio;
      state.selectedCampaign = snapshot.campaign_digest;
      state.activity = activity;
      state.fleet = fleet;
      state.control = control;
      state.collaboration = collaboration;
      state.steeringConfig = steeringConfig;
      if (!steeringConfig.configured) state.steering = null;
      state.events = [...state.events, ...eventResult.events].slice(-MAX_TIMELINE_EVENTS);
      state.eventCursor = eventResult.cursor;
      if (!state.graphModeInitialized) {
        state.graphMode = adaptive.state === "ready" ? "exploration" : "evidence";
        state.graphModeInitialized = true;
      }
      renderAll();
      dom["load-error"].hidden = true;
      setConnection("live", snapshot.lifecycle_status === "terminal" ? "Sealed" : "Live");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      dom["load-error-message"].textContent = message;
      dom["load-error"].hidden = false;
      setConnection("error", "Read failed");
    } finally {
      state.polling = false;
      if (state.refreshQueued && !state.stopped) {
        state.refreshQueued = false;
        window.queueMicrotask(() => refresh({ initial: true, force: true }));
      }
    }
  }

  function renderAll() {
    if (!state.snapshot) return;
    renderHeader();
    renderChecks();
    renderResources();
    renderGraphMode();
    renderFrontier();
    renderGraph();
    renderFleet();
    renderControl();
    renderTimeline();
    renderResearchReadiness();
    renderDossier();
    renderBlockers();
    if (state.selected) renderDetails(state.selected);
    if (!state.hashApplied) applyHashSelection();
  }

  function activeAttempt() {
    const attempts = state.snapshot.attempts || [];
    return attempts.find((attempt) => !attempt.journal_committed) || null;
  }

  function activityForAttempt(attempt) {
    const activity = state.activity;
    if (!attempt || !activity || activity.action_digest !== attempt.action_digest) return null;
    return activity;
  }

  function activitySummary(activity) {
    if (!activity) return "Waiting for worker heartbeat";
    if (activity.state === "stale") {
      return `Activity interrupted · heartbeat ${humanDuration(activity.age_ms)} old`;
    }
    if (activity.state === "unavailable") return "Waiting for worker heartbeat";
    if (activity.state === "finishing") return "Worker finished · committing atomic step";
    if (activity.state !== "active") return titleCase(activity.state);
    const parts = [titleCase(activity.phase), humanDuration(activity.elapsed_ms)];
    parts.push(`${Number(activity.event_count || 0)} events`);
    parts.push(`${Number(activity.tool_calls || 0)} tools`);
    if (Number(activity.network_requests || 0)) {
      parts.push(`${activity.network_requests} web`);
    }
    if (Array.isArray(activity.active_tool_types) && activity.active_tool_types.length) {
      parts.push(`active: ${activity.active_tool_types.map(titleCase).join(", ")}`);
    }
    return parts.join(" · ");
  }

  function renderHeader() {
    const snapshot = state.snapshot;
    renderCampaignSelector();
    dom["campaign-digest"].textContent = shortDigest(snapshot.campaign_digest, 18);
    dom["campaign-digest"].dataset.fullDigest = snapshot.campaign_digest;
    dom["lifecycle-badge"].textContent = titleCase(snapshot.lifecycle_status);
    dom["lifecycle-badge"].className = `badge ${snapshot.lifecycle_status === "terminal" ? "badge-terminal" : "badge-live"}`;
    dom["lifecycle-detail"].textContent = snapshot.incomplete_reason
      ? titleCase(snapshot.incomplete_reason)
      : `${snapshot.resources.completed_steps} committed steps`;
    dom["cursor-value"].textContent = String(state.eventCursor);

    const active = activeAttempt();
    const button = dom["active-node"];
    if (!active) {
      button.textContent = "None — journal is settled";
      delete button.dataset.activityState;
      button.removeAttribute("title");
      button.disabled = true;
      button.onclick = null;
      return;
    }
    const action = (snapshot.actions || []).find((item) => item.action_digest === active.action_digest);
    const activity = activityForAttempt(active);
    const label = action ? actionLabel(action) : shortDigest(active.action_digest);
    button.textContent = `${label} · ${activitySummary(activity)}`;
    button.dataset.activityState = activity ? activity.state : "unavailable";
    button.title = activity && activity.state === "stale"
      ? "The disposable, non-authoritative worker heartbeat expired; campaign state remains open."
      : "Inspect the selected attempt and authority-inert runtime activity.";
    button.disabled = false;
    button.onclick = () => select({
      type: "attempt",
      value: activity ? { ...active, ...Object.fromEntries(
        Object.entries(activity).map(([key, value]) => [`runtime_${key}`, value])
      ) } : active
    });
  }

  function renderCampaignSelector() {
    const portfolio = state.portfolio;
    const select = dom["campaign-select"];
    const campaigns = portfolio && Array.isArray(portfolio.campaigns)
      ? portfolio.campaigns
      : [];
    select.hidden = campaigns.length <= 1;
    if (campaigns.length <= 1) {
      replace(select);
      return;
    }
    const options = campaigns.map((campaign, index) => {
      const status = campaign.lifecycle_status === "terminal"
        ? campaign.stop_reason || "terminal"
        : campaign.open_decision ? "working" : "queued";
      const campaignLabel = typeof campaign.campaign_label === "string" && campaign.campaign_label
        ? campaign.campaign_label
        : titleCase(campaign.adapter_id);
      const option = element(
        "option",
        "",
        `${index + 1}. ${campaignLabel} · ${status} · ${shortDigest(campaign.campaign_digest, 10)}`,
      );
      option.value = campaign.campaign_digest;
      option.selected = campaign.campaign_digest === state.selectedCampaign;
      return option;
    });
    replace(select, ...options);
  }

  function renderChecks() {
    const counts = { valid_candidate: 0, invalid_candidate: 0, inconclusive: 0 };
    (state.snapshot.checks || []).forEach((check) => {
      if (Object.hasOwn(counts, check.verdict)) counts[check.verdict] += 1;
    });
    const spans = dom["checker-summary"].querySelectorAll(".check-count");
    if (spans[0]) spans[0].querySelector("b").textContent = counts.valid_candidate;
    if (spans[1]) spans[1].querySelector("b").textContent = counts.invalid_candidate;
    if (spans[2]) spans[2].querySelector("b").textContent = counts.inconclusive;
  }

  function meter(label, used, maximum, formatter) {
    const safeMaximum = Math.max(1, Number(maximum || 0));
    const ratio = Math.min(1, Math.max(0, Number(used || 0) / safeMaximum));
    const root = element("div", "meter");
    root.dataset.pressure = ratio >= 0.9 ? "critical" : ratio >= 0.72 ? "high" : "normal";
    const heading = element("div", "meter-heading");
    heading.append(element("strong", "", label), element("output", "", `${formatter(used)} / ${formatter(maximum)}`));
    const track = element("div", "meter-track");
    const fill = element("div", "meter-fill");
    fill.style.width = `${(ratio * 100).toFixed(2)}%`;
    track.append(fill);
    root.append(heading, track);
    return root;
  }

  function finiteAdaptiveNodeLimit(budget) {
    if (!budget || typeof budget !== "object") return null;
    const value = budget.max_nodes;
    return Number.isSafeInteger(value) && value > 0 ? value : null;
  }

  function adaptiveNodeCountLabel(counts, budget) {
    const materialized = Number.isSafeInteger(counts && counts.materialized_nodes)
      ? counts.materialized_nodes
      : 0;
    const limit = finiteAdaptiveNodeLimit(budget);
    return limit === null ? String(materialized) : `${materialized}/${limit}`;
  }

  function adaptiveSchedulingFacts(node) {
    const budget = state.adaptive && state.adaptive.exploration_budget;
    if (finiteAdaptiveNodeLimit(budget) !== null) {
      return {
        className: titleCase(node.allocation_pool || "ordinary"),
        effectivePriority: 0
      };
    }
    const causal = Number(node.depth || 0) >= 2
      || node.node_kind === "continue_research";
    const hint = Number.isSafeInteger(node.priority) ? node.priority : 0;
    return {
      className: causal ? "Causal lane" : "Global queue",
      effectivePriority: causal
        ? 500 + Math.floor(hint * 500 / 1000)
        : Math.floor(hint * 499 / 1000)
    };
  }

  function renderResources() {
    const resources = state.snapshot.resources;
    const adaptiveCounts = state.adaptive && state.adaptive.state === "ready"
      && state.adaptive.counts && typeof state.adaptive.counts === "object"
      ? state.adaptive.counts
      : null;
    const adaptiveBudget = state.adaptive && state.adaptive.state === "ready"
      && state.adaptive.exploration_budget
      && typeof state.adaptive.exploration_budget === "object"
      ? state.adaptive.exploration_budget
      : null;
    const adaptiveNodeLimit = finiteAdaptiveNodeLimit(adaptiveBudget);
    const explorationSummary = adaptiveCounts
      ? ` · ${adaptiveNodeCountLabel(adaptiveCounts, adaptiveBudget)}`
        + " exploration nodes"
      : "";
    const reserveSummary = adaptiveNodeLimit !== null
      && adaptiveCounts && adaptiveCounts.handoff_reserve_nodes
      ? ` · ${adaptiveCounts.handoff_reserve_used}`
        + `/${adaptiveCounts.handoff_reserve_nodes} handoff reserve`
      : "";
    const runWindow = state.runWindow && state.runWindow.configured === true
      && Number.isSafeInteger(state.runWindow.total_wall_time_ms)
      && state.runWindow.total_wall_time_ms > 0
      ? state.runWindow
      : null;
    const deadlineSummary = runWindow
      ? runWindow.state === "expired"
        ? " · campaign deadline reached"
        : ` · ${humanDuration(runWindow.remaining_wall_time_ms)} remaining`
      : "";
    dom["resource-mini"].textContent = (
      `${resources.completed_steps}/${resources.max_steps} steps`
      + ` · ${humanBytes(resources.total_output_bytes)}`
      + ` · ${humanDuration(resources.total_wall_time_ms)}`
      + explorationSummary
      + reserveSummary
      + deadlineSummary
    );
    const adaptiveMeters = adaptiveCounts
      ? [
        ...(adaptiveNodeLimit === null
          ? []
          : [meter(
            "Exploration nodes",
            adaptiveCounts.materialized_nodes,
            adaptiveNodeLimit,
            (value) => String(value)
          )]),
        ...(adaptiveNodeLimit !== null && adaptiveCounts.handoff_reserve_nodes
          ? [meter(
            "Post-integration reserve",
            adaptiveCounts.handoff_reserve_used,
            adaptiveCounts.handoff_reserve_nodes,
            (value) => String(value)
          )]
          : [])
      ]
      : [];
    const runWindowMeters = runWindow
      ? [meter(
        "Campaign window",
        runWindow.elapsed_wall_time_ms,
        runWindow.total_wall_time_ms,
        humanDuration
      )]
      : [];
    replace(
      dom["resource-meters"],
      meter("Steps", resources.completed_steps, resources.max_steps, (value) => String(value)),
      meter("Failures", resources.failed_steps, resources.max_failures || 1, (value) => String(value)),
      meter("Output", resources.total_output_bytes, resources.max_total_output_bytes, humanBytes),
      meter("Wall time", resources.total_wall_time_ms, resources.max_wall_time_ms, humanDuration),
      ...runWindowMeters,
      ...adaptiveMeters
    );
  }

  function latestFrontier() {
    const actions = state.snapshot.actions || [];
    if (!actions.length) return [];
    const ordinal = Math.max(...actions.map((action) => action.decision_ordinal));
    return actions
      .filter((action) => action.decision_ordinal === ordinal)
      .sort((left, right) => left.candidate_rank - right.candidate_rank);
  }

  function option(value, label) {
    const item = element("option", "", label);
    item.value = value;
    return item;
  }

  function setFilterOptions(mode) {
    if (state.filterMode === mode) return;
    state.filterMode = mode;
    if (mode === "exploration") {
      const kinds = Array.from(new Set(
        (state.adaptive && Array.isArray(state.adaptive.nodes) ? state.adaptive.nodes : [])
          .map((node) => node.node_kind)
          .filter((kind) => typeof kind === "string" && kind)
      )).sort();
      replace(
        dom["filter-type"],
        option("all", "All node kinds"),
        ...kinds.map((kind) => option(kind, titleCase(kind)))
      );
      replace(
        dom["filter-status"],
        option("all", "All branch states"),
        option("running", "Running"),
        option("ready", "Ready"),
        option("waiting_dependencies", "Waiting for dependencies"),
        option("proposed", "Pending proposal"),
        option("completed", "Completed research"),
        option("blocked", "Blocked"),
        option("exhausted", "Exhausted"),
        option("failed", "Failed execution"),
        option("deduplicated", "Deduplicated"),
        option("rejected", "Rejected proposal"),
        option("budget_exhausted", "Budget exhausted")
      );
    } else {
      replace(
        dom["filter-type"],
        option("all", "All entities"),
        option("claim", "Claims"),
        option("evidence", "Evidence"),
        option("artifact", "Artifacts"),
        option("assessment", "Assessments"),
        option("question", "Root question")
      );
      replace(
        dom["filter-status"],
        option("all", "All states"),
        option("active", "Active"),
        option("valid", "Positive research state"),
        option("invalid", "Rejected / refuting state"),
        option("inconclusive", "Inconclusive"),
        option("uncommitted", "Uncommitted")
      );
    }
  }

  function graphLegend(entries) {
    return entries.map(([kind, label]) => {
      const item = element("span");
      const glyphClass = kind.startsWith("relation-")
        ? `legend-line ${kind}`
        : `legend-dot ${kind}`;
      item.append(element("i", glyphClass), document.createTextNode(label));
      return item;
    });
  }

  function renderGraphMode() {
    const available = Boolean(state.adaptive && state.adaptive.state === "ready");
    if (!available && state.graphMode === "exploration") state.graphMode = "evidence";
    dom["graph-mode-exploration"].disabled = !available;
    dom["graph-mode-exploration"].setAttribute("aria-pressed", String(state.graphMode === "exploration"));
    dom["graph-mode-evidence"].setAttribute("aria-pressed", String(state.graphMode === "evidence"));
    setFilterOptions(state.graphMode);
    if (state.graphMode === "exploration") {
      dom["graph-eyebrow"].textContent = "Immutable adaptive state · no mathematical authority";
      dom["graph-heading"].textContent = "Exploration graph";
      dom["frontier-eyebrow"].textContent = "Checked successor records";
      dom["frontier-heading"].textContent = "Expansion frontier";
      dom["frontier-toggle-label"].textContent = "Show resolved proposals";
      dom["frontier-toggle-detail"].textContent = "Retain rejected, deduplicated, and materialized routes";
      dom["graph-empty-heading"].textContent = "Waiting for adaptive nodes";
      dom["graph-empty-detail"].textContent = "Runtime-created nodes appear after their immutable specifications enter the adaptive journal.";
      replace(dom["graph-legend"], ...graphLegend([
        ["relation-created_by", "Generated"],
        ["relation-depends_on", "Depends"],
        ["relation-joins", "Join"],
        ["relation-duplicate_of", "Duplicate"]
      ]));
    } else {
      dom["graph-eyebrow"].textContent = "Mathematical state";
      dom["graph-heading"].textContent = "Discovery graph";
      dom["frontier-eyebrow"].textContent = "Latest decision";
      dom["frontier-heading"].textContent = "Candidate frontier";
      dom["frontier-toggle-label"].textContent = "Show unselected candidates";
      dom["frontier-toggle-detail"].textContent = "Retain the full decision frontier";
      dom["graph-empty-heading"].textContent = "Waiting for mathematical nodes";
      dom["graph-empty-detail"].textContent = "The graph will assemble itself as claims and evidence enter the journal.";
      replace(dom["graph-legend"], ...graphLegend([
        ["claim", "Claim"],
        ["evidence", "Evidence"],
        ["artifact", "Artifact"],
        ["assessment", "Assessment"]
      ]));
    }
  }

  function renderAdaptiveFrontier() {
    const proposals = state.adaptive && Array.isArray(state.adaptive.proposals)
      ? state.adaptive.proposals
      : [];
    const showResolved = dom["show-unselected"].checked;
    const candidates = proposals.filter((proposal) => showResolved || proposal.disposition === "pending");
    dom["frontier-count"].textContent = String(candidates.length);
    if (!candidates.length) {
      const empty = element("div", "empty-state compact-empty");
      empty.append(element("span", "empty-glyph", "◇"), element("p", "", "No successor proposals in this view."));
      replace(dom["frontier-list"], empty);
      return;
    }
    replace(dom["frontier-list"], ...candidates.slice().reverse().map((proposal) => {
      const pending = proposal.disposition === "pending";
      const button = element("button", `frontier-item${pending ? " selected" : ""}`);
      button.type = "button";
      button.dataset.proposalDigest = proposal.proposal_digest;
      button.dataset.disposition = proposal.disposition;
      button.setAttribute("aria-current", state.selected && state.selected.value === proposal ? "true" : "false");
      button.append(element("span", "candidate-rank", `#${proposal.ordinal + 1}`));
      const main = element("span", "frontier-main");
      main.append(
        element("strong", "", proposal.proposed_display_label),
        element("small", "", `${titleCase(proposal.proposed_node_kind)} · ${shortDigest(proposal.proposal_digest, 16)}`)
      );
      button.append(main, element("span", "selection-tag", titleCase(proposal.disposition)));
      button.addEventListener("click", () => select({ type: "expansion proposal", value: proposal }));
      return button;
    }));
  }

  function renderFrontier() {
    if (state.graphMode === "exploration") {
      renderAdaptiveFrontier();
      return;
    }
    const showUnselected = dom["show-unselected"].checked;
    const candidates = latestFrontier().filter((action) => showUnselected || action.selected);
    dom["frontier-count"].textContent = String(candidates.length);
    if (!candidates.length) {
      const empty = element("div", "empty-state compact-empty");
      empty.append(element("span", "empty-glyph", "◇"), element("p", "", "No decision frontier yet."));
      replace(dom["frontier-list"], empty);
      return;
    }
    replace(dom["frontier-list"], ...candidates.map((action) => {
      const button = element("button", `frontier-item${action.selected ? " selected" : ""}`);
      button.type = "button";
      button.dataset.actionDigest = action.action_digest;
      button.dataset.selected = String(action.selected);
      button.setAttribute("aria-current", state.selected && state.selected.value === action ? "true" : "false");
      button.append(element("span", "candidate-rank", `#${action.candidate_rank + 1}`));
      const main = element("span", "frontier-main");
      main.append(
        element("strong", "", actionLabel(action)),
        element("small", "", `${titleCase(action.action_kind)} · ${shortDigest(action.action_digest, 16)}`)
      );
      button.append(main, element("span", "selection-tag", action.selected ? "selected" : "candidate"));
      button.addEventListener("click", () => select({ type: "action", value: action }));
      return button;
    }));
  }

  function assessmentStatus(kind) {
    if (["checked_instance", "empirically_supported", "ready_for_certification"].includes(kind)) return "valid";
    if (["refuted_by_checked_counterexample", "rejected"].includes(kind)) return "invalid";
    return "inconclusive";
  }

  function evidenceGraphModel() {
    const snapshot = state.snapshot;
    const nodes = [];
    const links = [];
    const ids = new Set();
    const artifactPayloads = new Map(
      (snapshot.artifacts || []).map((artifact) => [artifact.artifact_digest, artifact.payload_digest]),
    );
    const actions = new Map(
      (snapshot.actions || []).map((action) => [action.action_digest, action]),
    );
    const checks = new Map(
      (snapshot.checks || []).map((check) => [check.check_result_digest, check]),
    );
    const latestByClaim = latestAssessmentsBySubject(snapshot.assessments, actions);
    const latestLeanByClaim = latestAssessmentsBySubject(
      snapshot.assessments,
      actions,
      (assessment) => isLeanCheckAssessment(assessment, actions),
    );
    const add = (node) => {
      if (!node.id || ids.has(node.id)) return;
      ids.add(node.id);
      nodes.push(node);
    };

    add({ id: snapshot.root_question_digest, kind: "question", label: "Root research question", status: activeAttempt() ? "active" : "neutral", value: snapshot });
    (snapshot.claims || []).forEach((claim) => {
      const latest = latestByClaim.get(claim.claim_digest)?.assessment || null;
      const latestLean = latestLeanByClaim.get(claim.claim_digest)?.assessment || null;
      const verdict = leanAssessmentVerdict(latestLean, checks);
      const displayLabel = claimLabel(claim);
      const value = {
        ...claim,
        display_label: displayLabel,
        latest_lean_verdict: verdict || "not checked",
        latest_lean_diagnostic: latestLean ? latestLean.diagnostic || "" : "",
        latest_assessment_digest: latest ? latest.assessment_digest : "",
      };
      add({
        id: claim.claim_digest,
        kind: "claim",
        label: displayLabel,
        status: latest ? assessmentStatus(latest.kind) : "neutral",
        value,
        latestVerdict: verdict,
        previewDigest: artifactPayloads.get(claim.statement_artifact_digest),
      });
    });
    (snapshot.edges || []).forEach((value) => add({ id: value.edge_digest, kind: "evidence", label: value.kind, status: "neutral", value }));
    (snapshot.artifacts || []).forEach((value) => add({
      id: value.artifact_digest,
      kind: "artifact",
      label: artifactLabel(value),
      subtitle: artifactSubtitle(value),
      status: "neutral",
      value,
      previewDigest: value.payload_digest
    }));
    (snapshot.assessments || []).forEach((value) => add({ id: value.assessment_digest, kind: "assessment", label: value.kind, status: assessmentStatus(value.kind), value }));

    (snapshot.claims || []).forEach((claim) => {
      if (ids.has(claim.statement_artifact_digest)) links.push([claim.statement_artifact_digest, claim.claim_digest]);
      else links.push([snapshot.root_question_digest, claim.claim_digest]);
    });
    (snapshot.edges || []).forEach((edge) => {
      (edge.child_claim_digests || []).forEach((digest) => links.push([digest, edge.edge_digest]));
      (edge.evidence_artifact_digests || []).forEach((digest) => links.push([digest, edge.edge_digest]));
      links.push([edge.edge_digest, edge.parent_claim_digest]);
    });
    (snapshot.assessments || []).forEach((assessment) => {
      links.push([assessment.subject_claim_digest, assessment.assessment_digest]);
      (assessment.evidence_artifact_digests || []).forEach((digest) => links.push([digest, assessment.assessment_digest]));
    });
    links.push(...artifactParentLinks(snapshot.artifacts));
    return { nodes, links: links.filter(([from, to]) => ids.has(from) && ids.has(to)) };
  }

  function adaptiveNodeSubtitle(node) {
    if (node.phase === "waiting_dependencies") {
      return `${node.ready_dependency_count}/${node.required_dependency_count} dependencies ready`;
    }
    if (node.phase === "running") return "Activated campaign running";
    if (node.phase === "proposed") return "Awaiting expansion decision";
    if (node.phase === "deduplicated") return `Duplicate of ${shortDigest(node.duplicate_of_node_digest, 10)}`;
    if (node.terminal_disposition) return titleCase(node.terminal_disposition);
    return titleCase(node.phase);
  }

  function adaptiveGraphModel() {
    const adaptive = state.adaptive;
    if (!adaptive || adaptive.state !== "ready") return { nodes: [], links: [] };
    const nodes = (adaptive.nodes || []).map((value) => ({
      id: value.node_digest,
      kind: value.node_kind,
      label: value.display_label,
      subtitle: adaptiveNodeSubtitle(value),
      status: value.phase,
      value,
      depth: Number(value.depth || 0),
      creationRank: Number(value.creation_rank || 0),
      typeLabel: value.node_kind === "root" ? "root node" : value.node_kind
    }));
    const ids = new Set(nodes.map((node) => node.id));
    const links = (adaptive.edges || [])
      .filter((edge) => ids.has(edge.source_node_digest) && ids.has(edge.target_node_digest))
      .map((edge) => ({
        from: edge.source_node_digest,
        to: edge.target_node_digest,
        relation: edge.relation,
        id: edge.edge_digest,
        value: edge
      }));
    return { nodes, links };
  }

  function graphModel() {
    return state.graphMode === "exploration"
      ? adaptiveGraphModel()
      : evidenceGraphModel();
  }

  function graphSelection(node) {
    return {
      type: node.kind,
      value: node.value,
      graphId: node.id,
      previewDigest: node.previewDigest
    };
  }

  function selectGraphNode(node) {
    if (node) select(graphSelection(node));
  }

  function renderGraph() {
    if (!state.snapshot) return;
    const exploration = state.graphMode === "exploration";
    const query = dom["filter-search"].value.trim().toLowerCase();
    const typeFilter = dom["filter-type"].value;
    const statusFilter = dom["filter-status"].value;
    const revision = exploration ? state.adaptive?.revision : state.snapshot.cursor;
    const key = Number.isSafeInteger(revision) ? JSON.stringify([
      state.graphMode,
      state.snapshot.campaign_digest,
      exploration ? state.adaptive.exploration_digest : null,
      revision,
      query,
      typeFilter,
      statusFilter
    ]) : null;
    if (key !== null && state.graphKey === key) return;

    const model = graphModel();
    state.graphById = new Map(model.nodes.map((node) => [node.id, node]));
    const selectedNode = state.graphById.get(state.selected?.graphId);
    if (selectedNode) state.selected = graphSelection(selectedNode);
    dom["graph-empty"].hidden = model.nodes.length > 0;
    if (!model.nodes.length) {
      replace(dom["graph-nodes"]);
      replace(dom["graph-edges"]);
      state.graphExtent = "";
      state.graphKey = key;
      return;
    }

    const activeElement = document.activeElement;
    const focusedId = dom["graph-nodes"].contains(activeElement) ? activeElement.dataset.nodeId : null;
    const columns = { question: 0, claim: 1, evidence: 2, artifact: 3, assessment: 4 };
    const grouped = new Map();
    model.nodes.forEach((node) => {
      const group = exploration ? node.depth : node.kind;
      if (!grouped.has(group)) grouped.set(group, []);
      grouped.get(group).push(node);
    });
    grouped.forEach((values) => values.sort((left, right) => (
      exploration
        ? left.creationRank - right.creationRank
        : left.id.localeCompare(right.id)
    )));
    const columnWidth = 225;
    const rowHeight = 82;
    let maxRows = 1;
    let columnCount = 5;
    if (exploration) {
      const depths = Array.from(grouped.keys()).sort((left, right) => left - right);
      columnCount = Math.max(1, ...depths.map((depth) => Number(depth) + 1));
      depths.forEach((depth) => {
        const values = grouped.get(depth) || [];
        maxRows = Math.max(maxRows, values.length);
        values.forEach((node, row) => {
          node.x = 28 + Number(depth) * columnWidth;
          // Creation rank is immutable; using it as the within-depth order
          // keeps every existing row stable as later nodes are appended.
          node.y = 28 + row * rowHeight;
        });
      });
    } else {
      Object.entries(columns).forEach(([kind, column]) => {
        const values = grouped.get(kind) || [];
        maxRows = Math.max(maxRows, values.length);
        values.forEach((node, row) => {
          node.x = 28 + column * columnWidth;
          node.y = 28 + row * rowHeight;
        });
      });
    }
    const viewBoxHeight = Math.max(620, maxRows * rowHeight + 70);
    const viewBoxWidth = Math.max(1160, columnCount * columnWidth + 70);
    dom["proof-graph"].setAttribute("viewBox", `0 0 ${viewBoxWidth} ${viewBoxHeight}`);

    const visible = (node) => {
      const originalKind = node.value && typeof node.value.kind === "string"
        ? node.value.kind
        : "";
      const matchesText = !query || `${node.id} ${node.kind} ${node.label} ${node.subtitle || ""} ${originalKind}`.toLowerCase().includes(query);
      const matchesType = typeFilter === "all" || node.kind === typeFilter;
      const matchesStatus = statusFilter === "all" || node.status === statusFilter;
      return matchesText && matchesType && matchesStatus;
    };
    const visibleIds = new Set(model.nodes.filter(visible).map((node) => node.id));

    const edgeNodes = model.links.map((link) => {
      const { from, to, relation = "evidence" } = Array.isArray(link)
        ? { from: link[0], to: link[1] }
        : link;
      const source = state.graphById.get(from);
      const target = state.graphById.get(to);
      const dimmed = !visibleIds.has(from) || !visibleIds.has(to);
      return svgElement("path", {
        class: `graph-edge relation-${relation}${dimmed ? " dimmed" : ""}`,
        "data-edge-relation": relation,
        d: `M ${source.x + 160} ${source.y + 30} C ${source.x + 190} ${source.y + 30}, ${target.x - 30} ${target.y + 30}, ${target.x} ${target.y + 30}`
      });
    });

    const renderedNodes = model.nodes.map((node) => {
      const group = svgElement("g", {
        class: `graph-node${visibleIds.has(node.id) ? "" : " dimmed"}`,
        transform: `translate(${node.x} ${node.y})`,
        tabindex: "0",
        role: "button",
        "data-node-kind": node.kind,
        "data-node-id": node.id,
        "data-status": node.status,
        "data-phase": exploration ? node.status : "",
        "aria-label": `${titleCase(node.kind)}: ${titleCase(node.label)}`,
        "aria-current": state.selected && state.selected.graphId === node.id ? "true" : "false"
      });
      group.append(
        svgElement("rect", { class: "node-shape", width: 160, height: 60, rx: 9 }),
        svgElement("rect", { class: "node-accent", width: 4, height: 34, x: 9, y: 13, rx: 2 })
      );
      const typeText = svgElement("text", { class: "node-type", x: 22, y: 16 });
      typeText.textContent = node.typeLabel || node.kind;
      const labelText = svgElement("text", { class: "node-label", x: 22, y: 34 });
      labelText.textContent = titleCase(node.label).slice(0, 27);
      const digestText = svgElement("text", { class: "node-digest", x: 22, y: 49 });
      digestText.textContent = node.latestVerdict
        ? `Lean: ${node.latestVerdict}`
        : node.subtitle ? titleCase(node.subtitle).slice(0, 30) : shortDigest(node.id, 15);
      group.append(typeText, labelText, digestText);
      return group;
    });
    replace(dom["graph-edges"], ...edgeNodes);
    replace(dom["graph-nodes"], ...renderedNodes);
    if (focusedId) {
      dom["graph-nodes"].querySelector(`[data-node-id="${CSS.escape(focusedId)}"]`)?.focus({ preventScroll: true });
    }
    const extent = `${state.graphMode}:${model.nodes.length}:${columnCount}:${maxRows}:${viewBoxWidth}:${viewBoxHeight}`;
    if (!state.camera.userAdjusted && state.graphExtent !== extent) {
      fitGraph({ announce: false });
    } else {
      applyCamera();
    }
    state.graphExtent = extent;
    state.graphKey = key;
  }

  function renderGraphSelection() {
    const nodes = dom["graph-nodes"];
    nodes.querySelector('[aria-current="true"]')?.setAttribute("aria-current", "false");
    const id = state.selected?.graphId;
    if (id) nodes.querySelector(`[data-node-id="${CSS.escape(id)}"]`)?.setAttribute("aria-current", "true");
  }

  function eventTone(event) {
    if (event.event_type === "campaign_terminal") return "terminal";
    if (event.event_type === "step_selected") return "active";
    if (event.status && String(event.status).includes("invalid")) return "invalid";
    if (["step_committed", "attempt_check_recorded"].includes(event.event_type)) return "valid";
    return "neutral";
  }

  function renderTimeline() {
    const events = state.events;
    if (!events.length) {
      const item = element("li", "timeline-empty");
      item.append(element("span", "timeline-node"), element("strong", "", "No journal events yet"));
      replace(dom["execution-lane"], item);
      return;
    }
    const actions = new Map(
      (state.snapshot.actions || []).map((action) => [action.action_digest, action]),
    );
    const entries = events.map((event) => {
      const action = actionForEvent(event, actions);
      const item = element("li", "timeline-entry");
      item.dataset.tone = eventTone(event);
      item.dataset.eventCursor = String(event.cursor);
      item.append(element("span", "timeline-node"));
      const button = element("button", "timeline-button");
      button.type = "button";
      button.append(
        element("time", "", `cursor ${event.cursor}`),
        element("strong", "", action ? actionLabel(action) : titleCase(event.event_type)),
        element(
          "p",
          "",
          action
            ? `${titleCase(event.event_type)} · ${titleCase(action.action_kind)}`
            : shortDigest(event.record.record_id, 16)
        )
      );
      button.addEventListener("click", () => select({ type: "event", value: event }));
      item.append(button);
      return item;
    });
    const active = activeAttempt();
    const activity = activityForAttempt(active);
    if (activity && ["active", "finishing", "stale"].includes(activity.state)) {
      const action = actions.get(active.action_digest);
      const item = element("li", "timeline-entry runtime-activity-entry");
      item.dataset.tone = activity.state === "stale" ? "invalid" : "active";
      item.append(element("span", "timeline-node"));
      const button = element("button", "timeline-button");
      button.type = "button";
      button.append(
        element("time", "", activity.state === "stale" ? "stale heartbeat" : "live · non-authoritative"),
        element("strong", "", action ? actionLabel(action) : `Step ${active.ordinal}`),
        element("p", "", activitySummary(activity))
      );
      button.addEventListener("click", () => select({ type: "runtime activity", value: activity }));
      item.append(button);
      entries.push(item);
    }
    replace(dom["execution-lane"], ...entries);
  }

  function badge(text, tone = "neutral") {
    return element("span", `badge badge-${tone}`, text);
  }

  function keyValueGrid(entries, className = "detail-grid") {
    const list = element("dl", className);
    entries.forEach(([key, value]) => {
      list.append(element("dt", "", titleCase(key)), element("dd", "", value === null || value === undefined ? "—" : String(value)));
    });
    return list;
  }

  function renderResearchReadiness() {
    const readiness = latestRootResearchReadiness(state.snapshot);
    dom["research-readiness-badge"].textContent = readiness.label;
    dom["research-readiness-badge"].className = `badge badge-${readiness.tone}`;
    dom["research-readiness-detail"].textContent = readiness.detail;
  }

  function fleetStatusCopy(row) {
    if (row.expiry_transition_due) {
      return ["Expiry transition due", "Lease elapsed; broker sweep will retry or exhaust delivery."];
    }
    const descriptions = {
      pending: ["Pending", "Waiting for an eligible worker"],
      leased: ["Leased", row.lease_consumer_id ? `Running on ${row.lease_consumer_id}` : "Worker lease active"],
      completed: ["Staged", "Completion is durable and awaiting coordinator import"],
      acknowledged: ["Imported", "Coordinator reported journal import complete"],
      dead_letter: ["Delivery exhausted", "No mathematical conclusion is implied"]
    };
    return descriptions[row.durable_status] || [titleCase(row.durable_status), "Operational transport state"];
  }

  function renderFleet() {
    const fleet = state.fleet;
    renderCollaboration();
    renderFleetTopology(fleet, state.collaboration);
    if (!fleet || fleet.state !== "available") {
      const label = fleet && fleet.state === "unavailable" ? "Unavailable" : "Not configured";
      dom["fleet-state"].textContent = label;
      dom["fleet-state"].className = "badge badge-neutral";
      replace(dom["fleet-work-list"], element("li", "fleet-empty", label === "Unavailable"
        ? "The delivery database cannot be observed; the mathematical graph remains available."
        : "No distributed queue is attached to this campaign view."));
      replace(dom["fleet-consumers"], element("li", "fleet-empty", "Consumers appear after their first lease."));
      dom["fleet-summary"].querySelectorAll("b").forEach((node) => { node.textContent = "0"; });
      return;
    }
    const counts = fleet.counts || {};
    const settled = Number(counts.pending || 0) === 0
      && Number(counts.leased || 0) === 0
      && Number(counts.completed || 0) === 0;
    dom["fleet-state"].textContent = settled ? "Settled" : "Active";
    dom["fleet-state"].className = `badge ${settled ? "badge-terminal" : "badge-live"}`;
    const values = [counts.pending, counts.leased, counts.completed, counts.acknowledged, counts.dead_letter];
    dom["fleet-summary"].querySelectorAll("b").forEach((node, index) => {
      node.textContent = String(Number(values[index] || 0));
    });

    const rows = Array.isArray(fleet.work_rows) ? fleet.work_rows : [];
    if (!rows.length) {
      replace(dom["fleet-work-list"], element("li", "fleet-empty", "No delivery rows for this campaign."));
    } else {
      replace(dom["fleet-work-list"], ...rows.map((row) => {
        const [label, detail] = fleetStatusCopy(row);
        const item = element("li", "fleet-work");
        item.dataset.status = row.expiry_transition_due ? "expired" : row.durable_status;
        const heading = element("div", "fleet-work-heading");
        heading.append(
          element("strong", "", `Work #${row.sequence}`),
          element("span", "fleet-status-label", label)
        );
        const retry = Math.max(0, Number(row.delivery_count || 0) - 1);
        item.append(
          heading,
          element("p", "", detail),
          element("small", "", `${row.delivery_count}/${row.max_deliveries} deliveries${retry ? ` · ${retry} retries` : ""}`)
        );
        return item;
      }));
    }

    const consumers = Array.isArray(fleet.observed_consumers) ? fleet.observed_consumers : [];
    if (!consumers.length) {
      replace(dom["fleet-consumers"], element("li", "fleet-empty", "No consumer has retained lease history yet."));
    } else {
      const reports = new Map();
      distributedActivityRows(fleet).forEach((report) => {
        if (!reports.has(report.consumer_id)) reports.set(report.consumer_id, report);
      });
      replace(dom["fleet-consumers"], ...consumers.map((consumer) => {
        const report = reports.get(consumer.consumer_id) || null;
        const item = element("li", "fleet-consumer");
        item.dataset.activityState = report ? report.state : "historical";
        item.append(
          element("strong", "", consumer.consumer_id),
          element("span", "", report
            ? distributedActivitySummary(report)
            : `${consumer.leased_work_count} leased · ${consumer.completed_work_count} staged · ${consumer.acknowledged_work_count} imported`)
        );
        item.tabIndex = 0;
        item.setAttribute("role", "button");
        item.addEventListener("click", () => select({
          type: report ? "remote worker activity" : "distributed consumer",
          value: report || consumer,
        }));
        item.addEventListener("keydown", (event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            item.click();
          }
        });
        return item;
      }));
    }
  }

  function currentControlCampaign() {
    const campaigns = state.control && Array.isArray(state.control.campaigns)
      ? state.control.campaigns
      : [];
    const digest = state.snapshot && state.snapshot.campaign_digest;
    return campaigns.find((campaign) => campaign.campaign_digest === digest) || null;
  }

  function renderControl() {
    const control = state.control;
    const available = Boolean(control && control.configured && control.state === "available");
    const steeringConfigured = Boolean(
      state.steeringConfig && state.steeringConfig.configured
    );
    const panel = document.getElementById("operator-control");
    panel.dataset.state = available || steeringConfigured
      ? "available"
      : control && control.state || "unconfigured";
    dom["ui-mode-label"].textContent = available || steeringConfigured
      ? "Observer + authenticated coordinator control"
      : "Read-only observer";
    dom["control-state"].textContent = available
      ? `Revision ${Number(control.revision || 0)}`
      : control && control.state === "unavailable" ? "Unavailable" : "Not configured";
    dom["control-state"].className = `badge ${available ? "badge-live" : "badge-neutral"}`;

    const campaign = available ? currentControlCampaign() : null;
    dom["control-pause-resume"].disabled = !campaign || state.controlBusy;
    dom["control-set-priority"].disabled = !campaign || state.controlBusy;
    if (campaign) {
      const paused = campaign.state === "paused";
      dom["control-pause-resume"].textContent = paused ? "Resume new claims" : "Pause new claims";
      if (document.activeElement !== dom["control-priority"]) {
        dom["control-priority"].value = String(Number(campaign.priority || 0));
      }
      if (!state.controlBusy && !dom["control-feedback"].dataset.transient) {
        dom["control-feedback"].textContent = paused
          ? "New claims for this campaign are paused; existing leases may finish."
          : "New claims are admitted by coordinator priority.";
      }
    } else if (!available) {
      dom["control-feedback"].textContent = control && control.state === "unavailable"
        ? "The operational control plane cannot be reached."
        : "Control is disabled for this observer.";
    } else {
      dom["control-feedback"].textContent = "This campaign is not registered for steering.";
    }

    const workers = available && Array.isArray(control.workers) ? control.workers : [];
    if (!workers.length) {
      replace(dom["control-workers"], element("li", "fleet-empty", available
        ? "No worker enrollment is registered."
        : "No coordinator control plane is attached."));
    } else {
      replace(dom["control-workers"], ...workers.map((worker) => {
        const item = element("li", "control-worker");
        item.dataset.state = worker.state;
        const copy = element("div", "control-worker-copy");
        copy.append(
          element("strong", "", worker.principal_id),
          element("span", "", `${titleCase(worker.state)} · ${titleCase(worker.enrollment_source)} enrollment`)
        );
        item.append(copy);
        if (worker.state === "active") {
          const drain = element("button", "graph-button control-drain", "Drain");
          drain.type = "button";
          drain.disabled = state.controlBusy;
          drain.addEventListener("click", () => submitControl({
            command_kind: "drain",
            principal_id: worker.principal_id,
            schema_version: 1,
          }, `Drain requested for ${worker.principal_id}`));
          item.append(drain);
        }
        return item;
      }));
    }

    const audits = available && Array.isArray(control.recent_audits)
      ? control.recent_audits
      : [];
    if (!audits.length) {
      replace(dom["control-audits"], element("li", "fleet-empty", "No accepted transition is recorded."));
    } else {
      replace(dom["control-audits"], ...audits.slice(0, 12).map((audit) => {
        const item = element("li", "control-audit");
        item.append(
          element("strong", "", `${titleCase(audit.command_kind)} · ${audit.target_kind}`),
          element("span", "", `${audit.prior_state} → ${audit.new_state}`),
          element("small", "", `r${audit.new_revision} · ${audit.actor_principal_id}`)
        );
        item.tabIndex = 0;
        item.setAttribute("role", "button");
        item.addEventListener("click", () => select({ type: "operational control audit", value: audit }));
        return item;
      }));
    }
    if (state.controlFeedback) {
      dom["control-feedback"].textContent = state.controlFeedback;
    }
    renderSteering();
  }

  function canonicalJSON(value) {
    if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(",")}]`;
    if (value && typeof value === "object") {
      return `{${Object.keys(value).sort().map((key) => (
        `${JSON.stringify(key)}:${canonicalJSON(value[key])}`
      )).join(",")}}`;
    }
    return JSON.stringify(value);
  }

  function controlIdempotencyKey() {
    const words = new Uint32Array(4);
    crypto.getRandomValues(words);
    return `ui-${Array.from(words, (word) => word.toString(16).padStart(8, "0")).join("")}`;
  }

  async function submitControl(command, successMessage) {
    if (state.controlBusy || !state.control || state.control.state !== "available") return;
    const bearer = dom["control-token"].value;
    const operator = dom["control-operator"].value.trim();
    if (!operator || !bearer) {
      state.controlFeedback = "Enter the operator ID and bearer kept by this coordinator.";
      dom["control-feedback"].textContent = state.controlFeedback;
      return;
    }
    const now = Date.now();
    const envelope = {
      command,
      coordinator_epoch: state.control.coordinator_epoch,
      coordinator_id: state.control.coordinator_id,
      expected_revision: state.control.revision,
      expires_at_unix_ms: now + 60000,
      idempotency_key: controlIdempotencyKey(),
      issued_at_unix_ms: now,
      operator_principal_id: operator,
      profile: CONTROL_REQUEST_PROFILE,
      schema_version: 1,
    };
    state.controlBusy = true;
    dom["control-feedback"].dataset.transient = "true";
    state.controlFeedback = "Applying fenced coordinator command…";
    dom["control-feedback"].textContent = state.controlFeedback;
    renderControl();
    try {
      const exactBody = canonicalJSON(envelope);
      const postExactEnvelope = () => fetch("/api/v1/control", {
        method: "POST",
        cache: "no-store",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${bearer}`,
          "Content-Type": "application/json",
        },
        body: exactBody,
      });
      let response;
      try {
        response = await postExactEnvelope();
      } catch (_ambiguousResponse) {
        // One byte-exact retry exercises the coordinator's idempotency record
        // if the first request committed but its response was lost.
        response = await postExactEnvelope();
      }
      let value;
      try {
        value = await response.json();
      } catch (_error) {
        throw new Error(`HTTP ${response.status}: invalid control response`);
      }
      if (!response.ok) {
        const message = value && value.error && value.error.message;
        throw new Error(message || `HTTP ${response.status}`);
      }
      if (!value.control || value.authority_effect !== "none") {
        throw new Error("control response is malformed");
      }
      state.control = value.control;
      state.controlFeedback = successMessage;
      dom["control-feedback"].textContent = state.controlFeedback;
      showToast(successMessage);
    } catch (error) {
      state.controlFeedback = error instanceof Error ? error.message : String(error);
      dom["control-feedback"].textContent = state.controlFeedback;
      await refresh({ force: true });
    } finally {
      state.controlBusy = false;
      delete dom["control-feedback"].dataset.transient;
      renderControl();
    }
  }

  function currentSteeringNode() {
    if (
      state.graphMode !== "exploration"
      || !state.selected
      || !digestPattern.test(String(state.selected.graphId || ""))
      || !state.adaptive
      || !Array.isArray(state.adaptive.nodes)
    ) return null;
    return state.adaptive.nodes.find((node) => (
      node.node_digest === state.selected.graphId
    )) || null;
  }

  function steeringViewFor(nodeDigest) {
    return state.steering && Array.isArray(state.steering.nodes)
      ? state.steering.nodes.find((item) => item.node_digest === nodeDigest) || null
      : null;
  }

  function renderSteering() {
    const config = state.steeringConfig;
    const configured = Boolean(config && config.configured);
    const steering = state.steering;
    const authenticated = Boolean(
      steering && steering.configured && steering.state === "available"
    );
    const panel = dom["steering-control"];
    panel.dataset.state = !configured
      ? "unconfigured"
      : authenticated ? "available" : steering && steering.state || "locked";
    dom["steering-state"].textContent = !configured
      ? "Not configured"
      : authenticated
        ? `Revision ${Number(steering.revision || 0)}`
        : steering && steering.state === "unavailable"
          ? "Unavailable"
          : "Authentication required";
    dom["steering-state"].className = `badge ${authenticated ? "badge-live" : "badge-neutral"}`;
    dom["steering-authenticate"].disabled = !configured || state.steeringBusy;

    const node = currentSteeringNode();
    const nodeView = node ? steeringViewFor(node.node_digest) : null;
    const steerable = Boolean(
      node
      && node.materialized === true
      && ["ready", "waiting_dependencies"].includes(node.phase)
    );
    if (node) {
      const effectivePriority = nodeView
        ? nodeView.effective_priority
        : node.priority;
      dom["steering-target"].textContent = [
        node.display_label,
        titleCase(node.phase),
        nodeView && nodeView.deferred ? "deferred" : `priority ${effectivePriority}`,
      ].join(" · ");
      if (document.activeElement !== dom["steering-priority"]) {
        dom["steering-priority"].value = String(Number(effectivePriority || 0));
      }
    } else {
      dom["steering-target"].textContent = "Select an unactivated exploration node";
    }
    const maySubmit = configured && authenticated && steerable && !state.steeringBusy;
    dom["steering-defer"].disabled = !maySubmit || Boolean(nodeView && nodeView.deferred);
    dom["steering-release"].disabled = !maySubmit || !Boolean(
      nodeView && (nodeView.deferred || nodeView.priority_overridden)
    );
    dom["steering-set-priority"].disabled = !maySubmit;

    if (state.steeringFeedback) {
      dom["steering-feedback"].textContent = state.steeringFeedback;
    } else if (!configured) {
      dom["steering-feedback"].textContent = "Adaptive steering is not configured.";
    } else if (!authenticated) {
      dom["steering-feedback"].textContent = "Enter the coordinator operator credentials, then load the bounded immutable audit.";
    } else if (!node) {
      dom["steering-feedback"].textContent = "Select a node in the exploration graph to inspect its scheduling controls.";
    } else if (!steerable) {
      dom["steering-feedback"].textContent = "This node is already activated, terminal, or not materialized; scheduling controls are unavailable.";
    } else {
      dom["steering-feedback"].textContent = "Scheduling changes are fenced, append-only, and carry no mathematical authority.";
    }

    const proposals = authenticated && Array.isArray(steering.recent_proposals)
      ? steering.recent_proposals
      : [];
    const decisions = authenticated && Array.isArray(steering.recent_decisions)
      ? steering.recent_decisions
      : [];
    if (!proposals.length || proposals.length !== decisions.length) {
      replace(dom["steering-audits"], element(
        "li",
        "fleet-empty",
        authenticated
          ? "No immutable steering decision is recorded."
          : "Authenticate to inspect the bounded steering audit."
      ));
      return;
    }
    replace(dom["steering-audits"], ...proposals.map((proposal, index) => {
      const decision = decisions[index];
      const item = element("li", "steering-audit");
      item.append(
        element("strong", "", `${titleCase(proposal.action)} · ${titleCase(decision.disposition)}`),
        element("span", "", `${shortDigest(proposal.node_digest, 14)} · priority ${decision.effective_priority}${decision.deferred ? " · deferred" : ""}`),
        element("small", "", `r${decision.ordinal + 1} · ${proposal.operator_principal_id} · ${proposal.rationale}`)
      );
      item.tabIndex = 0;
      item.setAttribute("role", "button");
      item.setAttribute("aria-label", `Inspect ${proposal.action} steering decision`);
      const inspect = () => select({
        type: "node steering audit",
        value: {
          action: proposal.action,
          decision_digest: decision.decision_digest,
          disposition: decision.disposition,
          node_digest: proposal.node_digest,
          proposal_digest: proposal.proposal_digest,
          steering_decision: decision,
          steering_proposal: proposal,
        },
      });
      item.addEventListener("click", inspect);
      item.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          inspect();
        }
      });
      return item;
    }));
  }

  async function loadSteering() {
    if (
      state.steeringBusy
      || !state.steeringConfig
      || !state.steeringConfig.configured
    ) return;
    const operator = dom["control-operator"].value.trim();
    const bearer = dom["control-token"].value;
    if (!operator || !bearer) {
      state.steeringFeedback = "Enter the operator ID and bearer kept by this coordinator.";
      renderSteering();
      return;
    }
    state.steeringBusy = true;
    state.steeringFeedback = "Authenticating and loading the bounded steering audit…";
    renderSteering();
    try {
      const response = await fetch("/api/v1/steering?audit_limit=100", {
        cache: "no-store",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${bearer}`,
          "X-ProofGraph-Operator": operator,
        },
      });
      const value = await response.json();
      if (!response.ok) {
        throw new Error(value && value.error && value.error.message || `HTTP ${response.status}`);
      }
      if (
        !value.configured
        || value.state !== "available"
        || value.authority_effect !== "none"
        || !Array.isArray(value.recent_proposals)
        || !Array.isArray(value.recent_decisions)
      ) {
        throw new Error("adaptive steering snapshot is malformed");
      }
      state.steering = value;
      state.steeringFeedback = `Loaded ${value.recent_decisions.length} immutable steering decisions.`;
    } catch (error) {
      state.steering = null;
      state.steeringFeedback = error instanceof Error ? error.message : String(error);
    } finally {
      state.steeringBusy = false;
      renderSteering();
    }
  }

  async function submitSteering(action) {
    const node = currentSteeringNode();
    if (
      state.steeringBusy
      || !node
      || !state.steering
      || state.steering.state !== "available"
    ) return;
    const operator = dom["control-operator"].value.trim();
    const bearer = dom["control-token"].value;
    const rationale = dom["steering-rationale"].value.trim();
    if (!operator || !bearer || !rationale) {
      state.steeringFeedback = "Operator ID, bearer, and a nonempty audit rationale are required.";
      renderSteering();
      return;
    }
    const selectedPriority = Number(dom["steering-priority"].value);
    if (
      action === "set_priority"
      && (!Number.isInteger(selectedPriority) || selectedPriority < 0 || selectedPriority > 1000)
    ) {
      state.steeringFeedback = "Node priority must be an integer from 0 to 1000.";
      renderSteering();
      return;
    }
    const now = Date.now();
    const envelope = {
      action,
      expected_revision: state.steering.revision,
      expires_at_unix_ms: now + 60000,
      idempotency_key: controlIdempotencyKey(),
      issued_at_unix_ms: now,
      node_digest: node.node_digest,
      operator_principal_id: operator,
      priority: action === "set_priority" ? selectedPriority : null,
      profile: STEERING_REQUEST_PROFILE,
      rationale,
      schema_version: 1,
    };
    state.steeringBusy = true;
    state.steeringFeedback = `Submitting ${titleCase(action)} as an authority-inert scheduling proposal…`;
    renderSteering();
    try {
      const exactBody = canonicalJSON(envelope);
      const postExactEnvelope = () => fetch("/api/v1/steering", {
        method: "POST",
        cache: "no-store",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${bearer}`,
          "Content-Type": "application/json",
        },
        body: exactBody,
      });
      let response;
      try {
        response = await postExactEnvelope();
      } catch (_ambiguousResponse) {
        response = await postExactEnvelope();
      }
      const value = await response.json();
      if (!response.ok) {
        throw new Error(value && value.error && value.error.message || `HTTP ${response.status}`);
      }
      if (
        !value.application
        || !value.application.decision
        || !value.steering
        || value.authority_effect !== "none"
      ) {
        throw new Error("adaptive steering response is malformed");
      }
      state.steering = value.steering;
      const decision = value.application.decision;
      state.steeringFeedback = decision.disposition === "accepted"
        ? `${titleCase(action)} accepted at steering revision ${state.steering.revision}.`
        : `${titleCase(action)} recorded without effect · ${(decision.reason_codes || []).join(", ")}`;
      showToast(state.steeringFeedback);
    } catch (error) {
      state.steering = null;
      state.steeringFeedback = error instanceof Error ? error.message : String(error);
    } finally {
      state.steeringBusy = false;
      renderSteering();
    }
  }

  function distributedActivityRows(fleet) {
    const activity = fleet && fleet.activity;
    return activity && activity.state === "available" && Array.isArray(activity.activity_rows)
      ? activity.activity_rows
      : [];
  }

  function distributedActivitySummary(report) {
    if (!report) return "No authenticated activity report";
    if (report.state === "stale") {
      return `Stale · heartbeat ${humanDuration(report.age_ms)} old`;
    }
    const parts = [
      titleCase(report.phase),
      humanDuration(report.elapsed_ms),
      `${Number(report.event_count || 0)} events`,
      `${Number(report.tool_calls || 0)} tools`,
    ];
    if (Number(report.network_requests || 0)) parts.push(`${report.network_requests} web`);
    return parts.join(" · ");
  }

  function renderCollaboration() {
    const collaboration = state.collaboration;
    const available = Boolean(
      collaboration
      && collaboration.configured
      && collaboration.state === "available"
    );
    const recovery = dom["collaboration-recovery"];
    const coordinator = available ? collaboration.coordinator || {} : {};
    recovery.dataset.state = available ? coordinator.recovery_state || "not_reported" : "unconfigured";
    if (!available) {
      const unavailable = collaboration && collaboration.state === "unavailable";
      dom["collaboration-state"].textContent = unavailable ? "Unavailable" : "Not configured";
      dom["collaboration-state"].className = "badge badge-neutral";
      dom["collaboration-recovery-state"].textContent = "Not reported";
      dom["collaboration-recovery-detail"].textContent = unavailable
        ? "The host collaboration sources cannot currently form an exact view."
        : "Recovery and shared-storage health appear when the active coordinator publishes them.";
      replace(
        dom["collaboration-hosts"],
        element("li", "fleet-empty", unavailable
          ? "Host bindings or one of their operational sources are unavailable."
          : "Host bindings are not configured for this observer.")
      );
      return;
    }

    const hosts = Array.isArray(collaboration.hosts) ? collaboration.hosts : [];
    dom["collaboration-state"].textContent = `${Number(collaboration.host_count || 0)} hosts`;
    dom["collaboration-state"].className = "badge badge-live";
    const recoveryState = coordinator.recovery_state || "not_reported";
    dom["collaboration-recovery-state"].textContent = recoveryState === "not_reported"
      ? `Epoch ${Number(coordinator.coordinator_epoch || 0)} · recovery not reported`
      : `${titleCase(recoveryState)} · epoch ${Number(coordinator.coordinator_epoch || 0)}`;
    const recoveryFacts = [];
    if (coordinator.coordinator_instance_id) recoveryFacts.push(`instance ${coordinator.coordinator_instance_id}`);
    if (coordinator.storage_health && coordinator.storage_health !== "not_reported") {
      recoveryFacts.push(`storage ${titleCase(coordinator.storage_health)}`);
    }
    if (coordinator.last_recovery_reason) recoveryFacts.push(coordinator.last_recovery_reason);
    dom["collaboration-recovery-detail"].textContent = recoveryFacts.length
      ? recoveryFacts.join(" · ")
      : "The current control epoch is observed; leader lease, takeover, and storage health are not yet reported.";

    const cards = hosts.map((host) => {
      const item = element("li", "collaboration-host");
      item.dataset.activityState = host.activity_state || "unobserved";
      item.tabIndex = 0;
      item.setAttribute("role", "button");
      item.setAttribute("aria-label", `Inspect host ${host.display_label}`);
      const heading = element("div", "collaboration-host-heading");
      heading.append(
        element("strong", "", host.display_label),
        element("span", "fleet-status-label", titleCase(host.activity_state))
      );
      const delivery = host.delivery_counts || {};
      const workerNames = (host.workers || []).map((worker) => (
        `${worker.principal_id} · ${titleCase(worker.enrollment_state)}`
      ));
      item.append(
        heading,
        element("p", "", `${host.host_id} · ${Number(host.capacity_slots || 0)} declared slots`),
        element("small", "", `${Number(host.worker_count || 0)} workers · ${Number(host.consumer_count || 0)} consumers · ${Number(delivery.leased || 0)} leased`),
        element("span", "collaboration-worker-summary", workerNames.length
          ? workerNames.join(" · ")
          : `${Number(host.binding_count || 0)} trusted bindings · no matched enrollment view`)
      );
      const inspect = () => select({ type: "distributed host", value: host });
      item.addEventListener("click", inspect);
      item.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          inspect();
        }
      });
      return item;
    });
    if (Number(collaboration.unbound_worker_count || 0) || Number(collaboration.unattributed_consumer_count || 0)) {
      cards.push(element(
        "li",
        "collaboration-attribution-note",
        `${Number(collaboration.unbound_worker_count || 0)} unbound workers · ${Number(collaboration.unattributed_consumer_count || 0)} unattributed consumers; labels were not guessed.`
      ));
    }
    replace(
      dom["collaboration-hosts"],
      ...(cards.length ? cards : [element("li", "fleet-empty", "No trusted hosts are present in this bounded view.")])
    );
  }

  function renderTrustedCollaborationTopology(collaboration) {
    const hosts = Array.isArray(collaboration.hosts) ? collaboration.hosts : [];
    dom["fleet-activity-summary"].textContent = [
      `${Number(collaboration.host_count || 0)} trusted hosts`,
      `${Number(collaboration.attributed_consumer_count || 0)} authenticated consumers`,
    ].join(" · ");
    const workers = [];
    const consumers = [];
    const actionsByDigest = new Map();
    hosts.forEach((host) => {
      (host.workers || []).forEach((worker) => {
        const workerKey = `${host.host_id}\u0000${worker.principal_id}`;
        workers.push({ host, worker, key: workerKey });
        (worker.consumers || []).forEach((consumer) => {
          const consumerKey = `${workerKey}\u0000${consumer.consumer_id}`;
          consumers.push({ host, worker, consumer, key: consumerKey, workerKey });
          (consumer.assignments || []).forEach((assignment) => {
            const existing = actionsByDigest.get(assignment.action_digest);
            if (!existing) {
              actionsByDigest.set(assignment.action_digest, {
                action: assignment,
                consumerKeys: new Set([consumerKey]),
                states: [assignment.state],
              });
            } else {
              existing.consumerKeys.add(consumerKey);
              existing.states.push(assignment.state);
            }
          });
        });
      });
    });
    const actions = [...actionsByDigest.entries()].sort(([left], [right]) => left.localeCompare(right));
    const rowCount = Math.max(hosts.length, workers.length, consumers.length, actions.length, 1);
    const height = Math.max(190, rowCount * 72 + 34);
    const width = 1180;
    dom["fleet-topology"].setAttribute("viewBox", `0 0 ${width} ${height}`);
    const coordinatorPosition = { x: 20, y: height / 2 - 29, width: 170, height: 58 };
    const positions = (items, x, boxWidth) => new Map(items.map((item, index) => [item.key, {
      x,
      y: (height * (index + 1) / (items.length + 1)) - 27,
      width: boxWidth,
      height: 54,
    }]));
    const hostEntries = hosts.map((host) => ({ key: host.host_id, host }));
    const actionEntries = actions.map(([digest, value]) => ({ key: digest, digest, ...value }));
    const hostPositions = positions(hostEntries, 225, 175);
    const workerPositions = positions(workers, 435, 185);
    const consumerPositions = positions(consumers, 655, 205);
    const actionPositions = positions(actionEntries, 905, 245);
    const line = (from, to, className) => svgElement("path", {
      class: className,
      d: `M ${from.x + from.width} ${from.y + from.height / 2} C ${from.x + from.width + 28} ${from.y + from.height / 2}, ${to.x - 28} ${to.y + to.height / 2}, ${to.x} ${to.y + to.height / 2}`,
    });
    const links = [];
    hostEntries.forEach(({ host, key }) => {
      links.push(line(coordinatorPosition, hostPositions.get(key), `fleet-topology-link state-${host.activity_state}`));
    });
    workers.forEach(({ host, worker, key }) => {
      links.push(line(hostPositions.get(host.host_id), workerPositions.get(key), `fleet-topology-link state-${worker.activity_state}`));
    });
    consumers.forEach(({ consumer, key, workerKey }) => {
      links.push(line(workerPositions.get(workerKey), consumerPositions.get(key), `fleet-topology-link state-${consumer.activity_state}`));
    });
    actionEntries.forEach((entry) => {
      entry.consumerKeys.forEach((consumerKey) => {
        links.push(line(consumerPositions.get(consumerKey), actionPositions.get(entry.key), `fleet-topology-link state-${entry.states.includes("active") ? "active" : entry.states.includes("finishing") ? "finishing" : "stale"}`));
      });
    });

    const topologyNode = ({ position, kicker, label, detail, kind, stateName, onSelect }) => {
      const group = svgElement("g", {
        class: "fleet-topology-node",
        transform: `translate(${position.x} ${position.y})`,
        tabindex: "0",
        role: "button",
        "data-kind": kind,
        "data-state": stateName === "unobserved" ? "historical" : stateName,
        "aria-label": `${kicker}: ${label}`,
      });
      group.append(svgElement("rect", { width: position.width, height: position.height, rx: 9 }));
      const kickerText = svgElement("text", { class: "fleet-node-kicker", x: 12, y: 15 });
      kickerText.textContent = kicker;
      const labelText = svgElement("text", { class: "fleet-node-label", x: 12, y: 33 });
      labelText.textContent = String(label).slice(0, 31);
      const detailText = svgElement("text", { class: "fleet-node-detail", x: 12, y: 48 });
      detailText.textContent = String(detail).slice(0, 38);
      group.append(kickerText, labelText, detailText);
      group.addEventListener("click", onSelect);
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onSelect();
        }
      });
      return group;
    };
    const coordinator = collaboration.coordinator || {};
    const nodes = [topologyNode({
      position: coordinatorPosition,
      kicker: "COORDINATOR",
      label: coordinator.coordinator_id || "Coordinator",
      detail: `epoch ${Number(coordinator.coordinator_epoch || 0)} · recovery ${titleCase(coordinator.recovery_state)}`,
      kind: "coordinator",
      stateName: "active",
      onSelect: () => select({ type: "distributed coordinator", value: coordinator }),
    })];
    hostEntries.forEach(({ host, key }) => nodes.push(topologyNode({
      position: hostPositions.get(key),
      kicker: "PHYSICAL HOST",
      label: host.display_label,
      detail: `${host.worker_count} workers · ${host.consumer_count} consumers`,
      kind: "host",
      stateName: host.activity_state,
      onSelect: () => select({ type: "distributed host", value: host }),
    })));
    workers.forEach(({ worker, key }) => nodes.push(topologyNode({
      position: workerPositions.get(key),
      kicker: `${String(worker.enrollment_state).toUpperCase()} WORKER`,
      label: worker.principal_id,
      detail: `${worker.consumer_count} consumers · ${worker.capability_count} capabilities`,
      kind: "worker",
      stateName: worker.activity_state,
      onSelect: () => select({ type: "enrolled worker", value: worker }),
    })));
    consumers.forEach(({ consumer, key }) => nodes.push(topologyNode({
      position: consumerPositions.get(key),
      kicker: `${String(consumer.activity_state).toUpperCase()} CONSUMER`,
      label: consumer.consumer_id,
      detail: `${consumer.assignments.length} assignments · ${consumer.delivery_counts.leased} leased`,
      kind: "consumer",
      stateName: consumer.activity_state,
      onSelect: () => select({ type: "authenticated consumer", value: consumer }),
    })));
    actionEntries.forEach((entry) => {
      const action = (state.snapshot && state.snapshot.actions || [])
        .find((candidate) => candidate.action_digest === entry.digest);
      nodes.push(topologyNode({
        position: actionPositions.get(entry.key),
        kicker: "ASSIGNED ACTION",
        label: action ? actionLabel(action) : shortDigest(entry.digest, 20),
        detail: shortDigest(entry.digest, 28),
        kind: "action",
        stateName: entry.states.includes("active") ? "active" : entry.states.includes("finishing") ? "finishing" : "stale",
        onSelect: () => select({ type: "distributed action assignment", value: action || entry.action }),
      }));
    });
    replace(dom["fleet-topology-links"], ...links);
    replace(dom["fleet-topology-nodes"], ...nodes);
  }

  function renderFleetTopology(fleet, collaboration) {
    if (collaboration && collaboration.state === "available") {
      renderTrustedCollaborationTopology(collaboration);
      return;
    }
    const reports = distributedActivityRows(fleet);
    const historical = fleet && Array.isArray(fleet.observed_consumers)
      ? fleet.observed_consumers
      : [];
    const workers = new Map();
    historical.forEach((consumer) => workers.set(consumer.consumer_id, {
      consumerId: consumer.consumer_id,
      // A broker consumer label is not an authenticated principal or host.
      principalId: "unattributed",
      report: null,
      value: consumer,
    }));
    reports.forEach((report) => {
      const current = workers.get(report.consumer_id);
      if (current && current.report) return;
      workers.set(report.consumer_id, {
        consumerId: report.consumer_id,
        principalId: report.principal_id,
        report,
        value: report,
      });
    });
    const entries = [...workers.values()].sort((left, right) => (
      left.consumerId.localeCompare(right.consumerId)
    ));
    const counts = fleet && fleet.activity && fleet.activity.counts || {};
    if (fleet && fleet.activity && fleet.activity.state === "unavailable") {
      dom["fleet-activity-summary"].textContent = "Activity source unavailable";
    } else if (!entries.length) {
      dom["fleet-activity-summary"].textContent = "No live reports";
    } else {
      dom["fleet-activity-summary"].textContent = [
        `${Number(counts.active || 0)} active`,
        `${Number(counts.finishing || 0)} finishing`,
        `${Number(counts.stale || 0)} stale`,
      ].join(" · ");
    }

    const actions = [...new Set(
      reports.map((report) => report.action_digest).filter((digest) => digestPattern.test(digest)),
    )].sort();
    const height = Math.max(180, entries.length * 76 + 34, actions.length * 84 + 34);
    dom["fleet-topology"].setAttribute("viewBox", `0 0 900 ${height}`);
    const coordinator = { x: 24, y: Math.max(18, height / 2 - 29), width: 190, height: 58 };
    const actionPositions = new Map(actions.map((digest, index) => [digest, {
      x: 345,
      y: (height * (index + 1) / (actions.length + 1)) - 27,
      width: 190,
      height: 54,
    }]));
    const workerPositions = new Map(entries.map((entry, index) => [entry.consumerId, {
      x: actions.length ? 675 : 395,
      y: (height * (index + 1) / (entries.length + 1)) - 29,
      width: 200,
      height: 58,
    }]));

    const line = (from, to, className) => svgElement("path", {
      class: className,
      d: `M ${from.x + from.width} ${from.y + from.height / 2} C ${from.x + from.width + 55} ${from.y + from.height / 2}, ${to.x - 55} ${to.y + to.height / 2}, ${to.x} ${to.y + to.height / 2}`,
    });
    const links = [];
    actionPositions.forEach((position) => links.push(line(coordinator, position, "fleet-topology-link")));
    entries.forEach((entry) => {
      const target = workerPositions.get(entry.consumerId);
      const source = entry.report && actionPositions.get(entry.report.action_digest) || coordinator;
      links.push(line(source, target, `fleet-topology-link state-${entry.report ? entry.report.state : "historical"}`));
    });

    const node = ({ position, kicker, label, detail, kind, stateName, onSelect }) => {
      const group = svgElement("g", {
        class: "fleet-topology-node",
        transform: `translate(${position.x} ${position.y})`,
        tabindex: "0",
        role: "button",
        "data-kind": kind,
        "data-state": stateName || "historical",
        "aria-label": `${kicker}: ${label}`,
      });
      group.append(
        svgElement("rect", { width: position.width, height: position.height, rx: 9 }),
      );
      const kickerText = svgElement("text", { class: "fleet-node-kicker", x: 13, y: 16 });
      kickerText.textContent = kicker;
      const labelText = svgElement("text", { class: "fleet-node-label", x: 13, y: 34 });
      labelText.textContent = label.slice(0, 29);
      const detailText = svgElement("text", { class: "fleet-node-detail", x: 13, y: 49 });
      detailText.textContent = detail.slice(0, 35);
      group.append(kickerText, labelText, detailText);
      group.addEventListener("click", onSelect);
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          group.dispatchEvent(new MouseEvent("click"));
        }
      });
      return group;
    };
    const nodes = [node({
      position: coordinator,
      kicker: "AUTHORITY OWNER",
      label: "Coordinator",
      detail: fleet && fleet.state === "available" ? "fenced · journal writer" : "not connected",
      kind: "coordinator",
      stateName: fleet && fleet.state === "available" ? "active" : "historical",
      onSelect: () => select({ type: "distributed coordinator", value: {
        authority_effect: "operational only",
        campaign_digest: state.snapshot && state.snapshot.campaign_digest,
        fleet_state: fleet && fleet.state,
        journal_writer: true,
      } }),
    })];
    actionPositions.forEach((position, digest) => {
      const action = (state.snapshot && state.snapshot.actions || [])
        .find((candidate) => candidate.action_digest === digest);
      nodes.push(node({
        position,
        kicker: "ASSIGNED ACTION",
        label: action ? actionLabel(action) : shortDigest(digest, 18),
        detail: shortDigest(digest, 24),
        kind: "action",
        stateName: "active",
        onSelect: () => select({ type: "distributed action assignment", value: action || {
          action_digest: digest,
        } }),
      }));
    });
    entries.forEach((entry) => {
      const report = entry.report;
      nodes.push(node({
        position: workerPositions.get(entry.consumerId),
        kicker: report ? `${String(report.state).toUpperCase()} WORKER` : "OBSERVED WORKER",
        label: entry.consumerId,
        detail: report ? `${entry.principalId} · ${titleCase(report.phase)}` : entry.principalId,
        kind: "worker",
        stateName: report ? report.state : "historical",
        onSelect: () => select({
          type: report ? "remote worker activity" : "distributed consumer",
          value: entry.value,
        }),
      }));
    });
    replace(dom["fleet-topology-links"], ...links);
    replace(dom["fleet-topology-nodes"], ...nodes);
  }

  function renderDossier() {
    const dossier = state.snapshot.terminal_dossier;
    dom["dossier-panel"].dataset.terminal = dossier ? "true" : "false";
    if (!dossier) {
      replace(dom["dossier-content"], element("p", "muted-copy", "The terminal dossier appears only after the campaign is sealed."));
      return;
    }
    const statuses = element("div", "dossier-status");
    statuses.append(badge(titleCase(dossier.certification_status), "neutral"), badge(titleCase(dossier.mathematical_status), "warning"));
    replace(
      dom["dossier-content"],
      statuses,
      element("p", "dossier-stop", `Stop reason: ${titleCase(dossier.stop_reason)}`),
      keyValueGrid([
        ["completed steps", dossier.completed_steps], ["failed steps", dossier.failed_steps],
        ["checker-accepted steps", dossier.valid_candidate_checks], ["inconclusive checks", dossier.inconclusive_checks],
        ["artifacts", dossier.artifact_count], ["claims", dossier.claim_count],
        ["edges", dossier.edge_count], ["wall time", humanDuration(dossier.total_wall_time_ms)]
      ], "dossier-grid")
    );
  }

  function renderBlockers() {
    const snapshot = state.snapshot;
    const blockers = [];
    if (snapshot.incomplete_reason) blockers.push(["Campaign in progress", titleCase(snapshot.incomplete_reason)]);
    (snapshot.attempts || []).forEach((attempt) => {
      if (["failed", "inconclusive", "executing_uncommitted", "selected_not_started"].includes(attempt.status)) {
        const fact = Array.isArray(attempt.failure_facts) ? attempt.failure_facts[0] : null;
        const failureDetail = fact
          ? `${titleCase(fact.stage)} · ${fact.code}${fact.detail ? `: ${fact.detail}` : ""}`
          : attempt.diagnostic;
        const activity = attempt.journal_committed ? null : activityForAttempt(attempt);
        const status = activity && activity.state === "active"
          ? "Executing live"
          : activity && activity.state === "finishing"
            ? "Committing step"
            : activity && activity.state === "stale"
              ? "Execution heartbeat stale"
              : titleCase(attempt.status);
        const detail = attempt.journal_committed
          ? attempt.incomplete_reason || failureDetail || shortDigest(attempt.action_digest, 18)
          : activitySummary(activity);
        blockers.push([`Step ${attempt.ordinal}: ${status}`, detail]);
      }
    });
    (snapshot.checks || []).forEach((check) => {
      if (check.verdict !== "valid_candidate") blockers.push([titleCase(check.verdict), (check.reason_codes || []).join(", ")]);
    });
    const actions = new Map(
      (snapshot.actions || []).map((action) => [action.action_digest, action]),
    );
    latestAssessmentsBySubject(snapshot.assessments, actions).forEach(({ assessment }) => {
      if (["inconclusive", "rejected", "refuted_by_checked_counterexample"].includes(assessment.kind)) blockers.push([titleCase(assessment.kind), assessment.diagnostic || shortDigest(assessment.assessment_digest)]);
    });
    if (state.adaptive && state.adaptive.state === "ready") {
      (state.adaptive.nodes || []).forEach((node) => {
        if (["blocked", "exhausted", "failed", "budget_exhausted"].includes(node.phase)) {
          const reasons = Array.isArray(node.decision_reason_codes) && node.decision_reason_codes.length
            ? ` · ${node.decision_reason_codes.join(", ")}`
            : "";
          blockers.push([
            `${titleCase(node.phase)} · depth ${node.depth}`,
            `${node.display_label}${reasons}`
          ]);
        }
      });
    }
    dom["blocker-count"].textContent = String(blockers.length);
    if (!blockers.length) {
      const clear = element("li", "all-clear");
      clear.append(element("span", "", "✓ "), document.createTextNode("No explicit blockers recorded."));
      replace(dom["blocker-list"], clear);
      return;
    }
    replace(dom["blocker-list"], ...blockers.slice(0, 30).map(([heading, detail]) => {
      const item = element("li");
      item.append(element("strong", "", heading), document.createTextNode(detail));
      return item;
    }));
  }

  function previewButton(digest, label = "preview") {
    const button = element("button", "digest-link");
    button.type = "button";
    button.append(element("span", "", shortDigest(digest, 22)), element("b", "", label));
    button.addEventListener("click", () => loadPreview(digest));
    return button;
  }

  function renderDetails(selection) {
    const value = selection.value || {};
    const heading = selection.type === "artifact"
      ? artifactLabel(value)
      : value.display_label || value.proposed_display_label || value.kind || value.node_kind || value.action_kind || value.event_type || value.status || "Selection details";
    dom["inspector-kicker"].textContent = titleCase(selection.type);
    dom["inspector-heading"].textContent = titleCase(heading);
    const header = element("div", "detail-header");
    header.append(badge(titleCase(selection.type), value.verdict === "invalid_candidate" ? "invalid" : "neutral"));
    const identity = selection.graphId || value.node_digest || value.proposal_digest || value.decision_digest || value.action_digest || value.check_digest || value.payload_digest || value.record_id || value.assessment_digest || value.artifact_digest || value.claim_digest || value.edge_digest;
    header.append(element("h3", "", titleCase(heading)));
    if (identity) header.append(element("span", "detail-digest", identity));

    const scalarEntries = Object.entries(value)
      .filter(([, item]) => ["string", "number", "boolean"].includes(typeof item))
      .slice(0, 14)
      .map(([key, item]) => [key, digestPattern.test(String(item)) ? shortDigest(String(item), 18) : item]);
    const children = [header, keyValueGrid(scalarEntries)];
    if (value.node_digest && value.phase) {
      const scheduling = adaptiveSchedulingFacts(value);
      const section = element("section", "detail-section adaptive-state-detail");
      section.append(
        element("h4", "", "Adaptive branch state"),
        keyValueGrid([
          ["phase", titleCase(value.phase)],
          ["scheduling class", scheduling.className],
          ["effective coordinator priority", scheduling.effectivePriority],
          ["model priority hint", value.priority],
          ["depth", value.depth],
          ["creation rank", value.creation_rank],
          ["dependencies", `${value.ready_dependency_count}/${value.required_dependency_count} terminal`],
          ["materialized", value.materialized],
          ["campaign", value.campaign_digest ? shortDigest(value.campaign_digest, 18) : "—"],
          ["terminal disposition", value.terminal_disposition ? titleCase(value.terminal_disposition) : "—"],
          ["child proposals", `${value.outgoing_decision_count}/${value.outgoing_proposal_count} decided · ${value.pending_proposal_count} pending`]
        ], "detail-grid adaptive-state-grid")
      );
      children.push(section);
    }
    if (value.requested_budget && typeof value.requested_budget === "object") {
      const budget = value.requested_budget;
      const section = element("section", "detail-section");
      section.append(
        element("h4", "", "Allocated node budget"),
        keyValueGrid([
          ["wall time", humanDuration(budget.max_wall_time_ms)],
          ["tool calls", budget.max_tool_calls],
          ["search events", budget.max_search_events],
          ["output", humanBytes(budget.max_output_bytes)]
        ])
      );
      children.push(section);
    }
    if ([
      value.actual_wall_time_ms,
      value.actual_tool_calls,
      value.actual_search_events,
      value.actual_output_bytes
    ].some((item) => Number.isSafeInteger(item))) {
      const section = element("section", "detail-section");
      section.append(
        element("h4", "", "Terminal resource usage"),
        keyValueGrid([
          ["wall time", humanDuration(value.actual_wall_time_ms)],
          ["tool calls", value.actual_tool_calls],
          ["search events", value.actual_search_events],
          ["output", humanBytes(value.actual_output_bytes)]
        ])
      );
      children.push(section);
    }
    const provenanceEntries = artifactProvenanceEntries(value)
      .map(([key, item]) => [key, digestPattern.test(String(item)) ? shortDigest(String(item), 18) : item]);
    if (provenanceEntries.length) {
      const section = element("section", "detail-section");
      section.append(
        element("h4", "", "Artifact provenance"),
        keyValueGrid(provenanceEntries, "detail-grid provenance-grid")
      );
      children.push(section);
    }
    if (Array.isArray(value.parent_artifact_digests) && value.parent_artifact_digests.length) {
      const section = element("section", "detail-section");
      section.append(element("h4", "", "Artifact parents"));
      const list = element("div", "digest-list");
      value.parent_artifact_digests.forEach((digest) => {
        const button = element("button", "digest-link");
        button.type = "button";
        button.append(element("span", "", shortDigest(digest, 22)), element("b", "", "inspect"));
        button.addEventListener("click", () => selectGraphNode(state.graphById.get(digest)));
        list.append(button);
      });
      section.append(list);
      children.push(section);
    }
    const adaptiveRelations = [
      ["Parents", value.parent_node_digests],
      ["Dependencies", value.dependency_node_digests]
    ];
    adaptiveRelations.forEach(([label, digests]) => {
      if (!Array.isArray(digests) || !digests.length) return;
      const section = element("section", "detail-section");
      section.append(element("h4", "", label));
      const list = element("div", "digest-list");
      digests.forEach((digest) => {
        const button = element("button", "digest-link");
        button.type = "button";
        button.append(element("span", "", shortDigest(digest, 22)), element("b", "", "inspect"));
        button.addEventListener("click", () => selectGraphNode(state.graphById.get(digest)));
        list.append(button);
      });
      section.append(list);
      children.push(section);
    });
    const provenanceDigests = [
      ["Source proposal", value.source_proposal_digest],
      ["Expansion decision", value.expansion_decision_digest],
      ["Duplicate of", value.duplicate_of_node_digest],
      ["Activation", value.activation_digest],
      ["Node terminal", value.terminal_digest]
    ].filter(([, digest]) => digestPattern.test(String(digest || "")));
    if (provenanceDigests.length) {
      const section = element("section", "detail-section");
      section.append(element("h4", "", "Adaptive provenance"));
      const list = element("div", "digest-list");
      provenanceDigests.forEach(([label, digest]) => {
        const button = element("button", "digest-link");
        button.type = "button";
        button.append(element("span", "", shortDigest(digest, 22)), element("b", "", label));
        button.addEventListener("click", () => {
          const node = state.graphById.get(digest);
          if (node) selectGraphNode(node);
          const proposal = state.adaptive && (state.adaptive.proposals || []).find((item) => item.proposal_digest === digest);
          if (proposal) select({ type: "expansion proposal", value: proposal });
        });
        list.append(button);
      });
      section.append(list);
      children.push(section);
    }
    const digestValues = [];
    Object.entries(value).forEach(([key, item]) => {
      if (key === "payload_digest" && digestPattern.test(item)) digestValues.push([item, key]);
      if (["output_blob_digests", "observation_payload_digests"].includes(key) && Array.isArray(item)) {
        item.filter((digest) => digestPattern.test(digest)).forEach((digest) => digestValues.push([digest, key]));
      }
    });
    if (selection.previewDigest && digestPattern.test(selection.previewDigest)) digestValues.unshift([selection.previewDigest, "payload"]);
    if (digestValues.length) {
      const section = element("section", "detail-section");
      section.append(element("h4", "", "Referenced payloads"));
      const list = element("div", "digest-list");
      digestValues.slice(0, 16).forEach(([digest, label]) => list.append(previewButton(digest, label)));
      section.append(list);
      children.push(section);
    }
    if (Array.isArray(value.reason_codes) && value.reason_codes.length) {
      const section = element("section", "detail-section");
      section.append(element("h4", "", "Reason codes"));
      const list = element("ul", "reason-list");
      value.reason_codes.forEach((reason) => list.append(element("li", "", reason)));
      section.append(list);
      children.push(section);
    }
    if (Array.isArray(value.decision_reason_codes) && value.decision_reason_codes.length) {
      const section = element("section", "detail-section");
      section.append(element("h4", "", "Expansion decision reasons"));
      const list = element("ul", "reason-list");
      value.decision_reason_codes.forEach((reason) => list.append(element("li", "", reason)));
      section.append(list);
      children.push(section);
    }
    if (
      value.steering_proposal
      && typeof value.steering_proposal === "object"
      && value.steering_decision
      && typeof value.steering_decision === "object"
    ) {
      const proposal = value.steering_proposal;
      const decision = value.steering_decision;
      const proposalSection = element("section", "detail-section steering-audit-detail");
      proposalSection.append(
        element("h4", "", "Immutable operator proposal"),
        keyValueGrid([
          ["action", titleCase(proposal.action)],
          ["operator", proposal.operator_principal_id],
          ["rationale", proposal.rationale],
          ["expected revision", proposal.expected_revision],
          ["issued", formatTimestamp(proposal.issued_at_unix_ms)],
          ["expires", formatTimestamp(proposal.expires_at_unix_ms)],
          ["coordinator epoch", proposal.coordinator_epoch],
          ["proposal digest", shortDigest(proposal.proposal_digest, 22)],
        ])
      );
      const decisionSection = element("section", "detail-section steering-audit-detail");
      decisionSection.append(
        element("h4", "", "Immutable coordinator decision"),
        keyValueGrid([
          ["disposition", titleCase(decision.disposition)],
          ["reasons", Array.isArray(decision.reason_codes) ? decision.reason_codes.join(", ") : "—"],
          ["effective priority", decision.effective_priority],
          ["priority overridden", decision.priority_overridden],
          ["deferred", decision.deferred],
          ["decided", formatTimestamp(decision.decided_at_unix_ms)],
          ["coordinator epoch", decision.coordinator_epoch],
          ["decision digest", shortDigest(decision.decision_digest, 22)],
        ])
      );
      children.push(proposalSection, decisionSection);
    }
    if (Array.isArray(value.failure_facts) && value.failure_facts.length) {
      const section = element("section", "detail-section");
      section.append(element("h4", "", "Failure facts"));
      const list = element("ul", "reason-list");
      value.failure_facts.forEach((fact) => {
        const detail = fact.detail ? ` · ${fact.detail}` : "";
        list.append(element("li", "", `${titleCase(fact.stage)} · ${fact.code}${detail}`));
      });
      section.append(list);
      children.push(section);
    }
    if (typeof value.diagnostic === "string" && value.diagnostic) {
      const section = element("section", "detail-section");
      section.append(element("h4", "", "Diagnostic"), element("p", "diagnostic-copy", value.diagnostic));
      children.push(section);
    }
    replace(dom["node-detail"], ...children);
  }

  function select(selection) {
    state.selected = selection;
    const identity = selection.graphId || (selection.value && (
      selection.value.node_digest || selection.value.proposal_digest || selection.value.decision_digest ||
      selection.value.action_digest || selection.value.check_digest ||
      selection.value.assessment_digest || selection.value.artifact_digest ||
      selection.value.claim_digest || selection.value.edge_digest
    ));
    if (identity && digestPattern.test(identity)) {
      history.replaceState(null, "", `#${identity}`);
    }
    renderDetails(selection);
    renderFrontier();
    renderGraphSelection();
    renderSteering();
    if (selection.previewDigest) loadPreview(selection.previewDigest);
    else clearPreview();
  }

  function clearSelection() {
    state.selected = null;
    history.replaceState(null, "", `${location.pathname}${location.search}`);
    dom["inspector-kicker"].textContent = "Inspector";
    dom["inspector-heading"].textContent = "Selection details";
    const empty = element("div", "empty-state");
    empty.append(element("span", "empty-glyph", "⌁"), element("h3", "", "Nothing selected"), element("p", "", "Choose a graph node, frontier candidate, checker event, or output digest to inspect its provenance."));
    replace(dom["node-detail"], empty);
    renderFrontier();
    renderGraphSelection();
    renderSteering();
    clearPreview();
  }

  function applyHashSelection() {
    state.hashApplied = true;
    let requested = "";
    try {
      requested = decodeURIComponent(location.hash.slice(1));
    } catch (_error) {
      return;
    }
    if (!digestPattern.test(requested)) return;
    const node = state.graphById.get(requested);
    if (node) {
      selectGraphNode(node);
      return;
    }
    const action = (state.snapshot.actions || []).find((item) => item.action_digest === requested);
    if (action) {
      select({ type: "action", value: action });
      return;
    }
    const proposal = ((state.adaptive && state.adaptive.proposals) || []).find((item) => (
      item.proposal_digest === requested || item.decision_digest === requested
    ));
    if (proposal) select({ type: "expansion proposal", value: proposal });
  }

  function clearPreview() {
    state.previewRequest += 1;
    state.previewText = "";
    dom["copy-preview"].disabled = true;
    replace(dom["artifact-preview"], element("p", "muted-copy", "Select an artifact to preview its contents."));
  }

  async function loadPreview(digest) {
    if (!digestPattern.test(digest)) return;
    const request = ++state.previewRequest;
    state.previewText = "";
    const loading = element("div", "preview-loading");
    loading.append(element("span", "spinner"), element("span", "", "Loading bounded preview…"));
    replace(dom["artifact-preview"], loading);
    dom["copy-preview"].disabled = true;
    try {
      const preview = await requestJson(`/api/v1/preview/${digest}`);
      if (request !== state.previewRequest) return;
      const meta = element("div", "preview-meta");
      meta.append(element("span", "", `${humanBytes(preview.preview_byte_length)} of ${humanBytes(preview.byte_length)}`), element("span", "", `${preview.encoding}${preview.truncated ? " · truncated" : ""}`));
      const content = element("pre", "preview-content", preview.content);
      replace(dom["artifact-preview"], meta, content);
      state.previewText = preview.content;
      dom["copy-preview"].disabled = false;
    } catch (error) {
      if (request !== state.previewRequest) return;
      replace(dom["artifact-preview"], element("p", "muted-copy", error instanceof Error ? error.message : String(error)));
    }
  }

  function applyCamera() {
    const { scale, x, y } = state.camera;
    dom["graph-camera"].setAttribute("transform", `translate(${x} ${y}) scale(${scale})`);
  }

  function pointInGraph(clientX, clientY) {
    const svg = dom["proof-graph"];
    const matrix = svg.getScreenCTM();
    if (matrix) {
      const point = svg.createSVGPoint();
      point.x = clientX;
      point.y = clientY;
      return point.matrixTransform(matrix.inverse());
    }

    // A conservative fallback for browsers temporarily lacking a screen CTM,
    // such as while the panel is transitioning between responsive layouts.
    const bounds = svg.getBoundingClientRect();
    const viewBox = svg.viewBox.baseVal;
    const ratio = Math.min(bounds.width / viewBox.width, bounds.height / viewBox.height) || 1;
    const insetX = (bounds.width - viewBox.width * ratio) / 2;
    const insetY = (bounds.height - viewBox.height * ratio) / 2;
    return {
      x: viewBox.x + (clientX - bounds.left - insetX) / ratio,
      y: viewBox.y + (clientY - bounds.top - insetY) / ratio
    };
  }

  function graphCenter() {
    const bounds = dom["graph-viewport"].getBoundingClientRect();
    return pointInGraph(bounds.left + bounds.width / 2, bounds.top + bounds.height / 2);
  }

  function zoom(factor, anchor = graphCenter()) {
    const previous = state.camera.scale;
    const next = Math.min(MAX_GRAPH_SCALE, Math.max(MIN_GRAPH_SCALE, previous * factor));
    if (!Number.isFinite(next) || Math.abs(next - previous) < 1e-9) return;
    const contentX = (anchor.x - state.camera.x) / previous;
    const contentY = (anchor.y - state.camera.y) / previous;
    state.camera.x = anchor.x - contentX * next;
    state.camera.y = anchor.y - contentY * next;
    state.camera.scale = next;
    state.camera.userAdjusted = true;
    applyCamera();
  }

  function fitGraph({ announce = true } = {}) {
    // The SVG viewBox is itself derived from the complete graph extent, so
    // the identity camera is the exact, stable fit-to-content transform.
    state.camera = { scale: 1, x: 0, y: 0, userAdjusted: false };
    applyCamera();
    if (announce) showToast("Graph fitted to view");
  }

  function bindInteractions() {
    dom["refresh-button"].addEventListener("click", () => refresh({ force: true }));
    dom["retry-button"].addEventListener("click", () => refresh({ force: true }));
    dom["close-inspector"].addEventListener("click", clearSelection);
    dom["show-unselected"].addEventListener("change", renderFrontier);
    const chooseGraphMode = (mode) => {
      if (mode === "exploration" && (!state.adaptive || state.adaptive.state !== "ready")) return;
      if (state.graphMode === mode) return;
      state.graphMode = mode;
      state.filterMode = "";
      state.graphExtent = "";
      state.camera = { scale: 1, x: 0, y: 0, userAdjusted: false };
      clearSelection();
      renderGraphMode();
      renderFrontier();
      renderGraph();
    };
    dom["graph-mode-exploration"].addEventListener("click", () => chooseGraphMode("exploration"));
    dom["graph-mode-evidence"].addEventListener("click", () => chooseGraphMode("evidence"));
    [dom["filter-search"], dom["filter-type"], dom["filter-status"]].forEach((control) => control.addEventListener("input", renderGraph));
    dom["clear-filters"].addEventListener("click", () => {
      dom["filter-search"].value = "";
      dom["filter-type"].value = "all";
      dom["filter-status"].value = "all";
      dom["show-unselected"].checked = true;
      renderFrontier();
      renderGraph();
    });
    dom["zoom-in"].addEventListener("click", () => zoom(1.5));
    dom["zoom-out"].addEventListener("click", () => zoom(1 / 1.5));
    dom["fit-graph"].addEventListener("click", fitGraph);
    dom["campaign-digest"].addEventListener("click", async () => {
      const digest = dom["campaign-digest"].dataset.fullDigest;
      if (digest) {
        await navigator.clipboard.writeText(digest);
        showToast("Campaign digest copied");
      }
    });
    dom["campaign-select"].addEventListener("change", () => {
      const selected = dom["campaign-select"].value;
      if (!digestPattern.test(selected) || selected === state.selectedCampaign) return;
      state.refreshGeneration += 1;
      state.selectedCampaign = selected;
      state.snapshot = null;
      state.adaptive = null;
      state.runWindow = null;
      state.activity = null;
      state.control = null;
      state.collaboration = null;
      state.steeringConfig = null;
      state.steering = null;
      state.steeringFeedback = "";
      state.fleet = null;
      state.events = [];
      state.eventCursor = 0;
      state.selected = null;
      state.graphKey = null;
      state.hashApplied = false;
      state.camera = { scale: 1, x: 0, y: 0, userAdjusted: false };
      clearPreview();
      const locationUrl = new URL(location.href);
      locationUrl.searchParams.set("campaign", selected);
      locationUrl.hash = "";
      history.replaceState(null, "", locationUrl);
      refresh({ initial: true, force: true });
    });
    dom["copy-preview"].addEventListener("click", async () => {
      if (state.previewText) {
        await navigator.clipboard.writeText(state.previewText);
        showToast("Preview copied");
      }
    });
    dom["control-pause-resume"].addEventListener("click", () => {
      const campaign = currentControlCampaign();
      if (!campaign) return;
      const commandKind = campaign.state === "paused" ? "resume" : "pause";
      submitControl({
        campaign_digest: campaign.campaign_digest,
        command_kind: commandKind,
        schema_version: 1,
      }, commandKind === "pause" ? "New claims paused" : "New claims resumed");
    });
    dom["control-set-priority"].addEventListener("click", () => {
      const campaign = currentControlCampaign();
      const priority = Number(dom["control-priority"].value);
      if (!campaign || !Number.isInteger(priority) || priority < 0 || priority > 1000) {
        state.controlFeedback = "Priority must be an integer from 0 to 1000.";
        renderControl();
        return;
      }
      submitControl({
        campaign_digest: campaign.campaign_digest,
        command_kind: "prioritize",
        priority,
        schema_version: 1,
      }, `Campaign priority set to ${priority}`);
    });
    dom["steering-authenticate"].addEventListener("click", loadSteering);
    dom["steering-defer"].addEventListener("click", () => submitSteering("defer"));
    dom["steering-release"].addEventListener("click", () => submitSteering("release"));
    dom["steering-set-priority"].addEventListener("click", () => submitSteering("set_priority"));
    [dom["control-operator"], dom["control-token"]].forEach((credential) => {
      credential.addEventListener("input", () => {
        if (!state.steering) return;
        state.steering = null;
        state.steeringFeedback = "Credentials changed; authenticate again to load steering state.";
        renderSteering();
      });
    });

    dom["graph-viewport"].addEventListener("wheel", (event) => {
      event.preventDefault();
      const pageScale = event.deltaMode === WheelEvent.DOM_DELTA_PAGE
        ? dom["graph-viewport"].clientHeight
        : event.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16 : 1;
      const normalizedDelta = Math.max(-1200, Math.min(1200, event.deltaY * pageScale));
      zoom(Math.exp(-normalizedDelta * 0.0017), pointInGraph(event.clientX, event.clientY));
    }, { passive: false });
    dom["graph-viewport"].addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || event.isPrimary === false) return;
      const graphNode = event.target.closest(".graph-node");
      state.drag = {
        pointerId: event.pointerId,
        clientX: event.clientX,
        clientY: event.clientY,
        point: pointInGraph(event.clientX, event.clientY),
        x: state.camera.x,
        y: state.camera.y,
        moved: false,
        nodeId: graphNode ? graphNode.dataset.nodeId : null
      };
      try {
        dom["graph-viewport"].setPointerCapture(event.pointerId);
      } catch (_error) {
        // Capture can fail if the pointer ended between dispatch and capture.
      }
    });
    dom["graph-viewport"].addEventListener("pointermove", (event) => {
      if (!state.drag || state.drag.pointerId !== event.pointerId) return;
      const clientDistance = Math.hypot(event.clientX - state.drag.clientX, event.clientY - state.drag.clientY);
      if (!state.drag.moved && clientDistance < PAN_THRESHOLD_PX) return;
      if (!state.drag.moved) {
        state.drag.moved = true;
        dom["graph-viewport"].classList.add("is-panning");
      }
      event.preventDefault();
      const point = pointInGraph(event.clientX, event.clientY);
      state.camera.x = state.drag.x + point.x - state.drag.point.x;
      state.camera.y = state.drag.y + point.y - state.drag.point.y;
      state.camera.userAdjusted = true;
      applyCamera();
    });
    const stopDrag = (event, activateNode = false) => {
      if (!state.drag || (event.pointerId !== undefined && state.drag.pointerId !== event.pointerId)) return;
      const nodeId = activateNode && !state.drag.moved ? state.drag.nodeId : null;
      if (state.drag.moved || nodeId) state.suppressGraphClickUntil = performance.now() + 250;
      const pointerId = state.drag.pointerId;
      state.drag = null;
      dom["graph-viewport"].classList.remove("is-panning");
      if (dom["graph-viewport"].hasPointerCapture(pointerId)) {
        dom["graph-viewport"].releasePointerCapture(pointerId);
      }
      // Pointer capture deliberately belongs to the viewport so dragging can
      // continue over any node or outside the panel. Activate the original
      // node explicitly when the gesture stayed below the pan threshold.
      if (nodeId) selectGraphNode(state.graphById.get(nodeId));
    };
    dom["graph-viewport"].addEventListener("pointerup", (event) => stopDrag(event, true));
    dom["graph-viewport"].addEventListener("pointercancel", (event) => stopDrag(event));
    dom["graph-viewport"].addEventListener("lostpointercapture", (event) => stopDrag(event));
    dom["graph-viewport"].addEventListener("click", (event) => {
      // Suppress only the compatibility click emitted after a pointer drag.
      // Keyboard activation has detail=0 and must remain available even when
      // it immediately follows a pan gesture.
      if (event.detail > 0 && performance.now() < state.suppressGraphClickUntil) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }, true);
    dom["graph-viewport"].addEventListener("dblclick", (event) => {
      if (!event.target.closest(".graph-node")) fitGraph();
    });
    dom["graph-nodes"].addEventListener("click", (event) => {
      const id = event.target.closest(".graph-node")?.dataset.nodeId;
      if (id) selectGraphNode(state.graphById.get(id));
    });
    dom["proof-graph"].addEventListener("keydown", (event) => {
      const nodeId = event.target.closest(".graph-node")?.dataset.nodeId;
      if (nodeId && (event.key === "Enter" || event.key === " ")) {
        event.preventDefault();
        selectGraphNode(state.graphById.get(nodeId));
        return;
      }
      if (["+", "="].includes(event.key)) { event.preventDefault(); zoom(1.5); }
      if (event.key === "-") { event.preventDefault(); zoom(1 / 1.5); }
      if (event.key.toLowerCase() === "f" || event.key === "0") { event.preventDefault(); fitGraph(); }
      if (["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp"].includes(event.key)) {
        event.preventDefault();
        const groups = Array.from(dom["graph-nodes"].querySelectorAll(".graph-node:not(.dimmed)"));
        if (!groups.length) return;
        const current = document.activeElement;
        const index = Math.max(0, groups.indexOf(current));
        const direction = ["ArrowRight", "ArrowDown"].includes(event.key) ? 1 : -1;
        groups[(index + direction + groups.length) % groups.length].focus();
      }
    });
    window.addEventListener("beforeunload", () => { state.stopped = true; });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) refresh({ force: true });
    });
  }

  async function start() {
    const requestedCampaign = new URL(location.href).searchParams.get("campaign");
    if (requestedCampaign && digestPattern.test(requestedCampaign)) {
      state.selectedCampaign = requestedCampaign;
    }
    bindInteractions();
    await refresh({ initial: true, force: true });
    window.setInterval(() => {
      // A campaign terminal is immutable only after the event stream has
      // caught up to the exact snapshot prefix. Snapshot and event requests
      // run concurrently, so the terminal snapshot can legitimately arrive
      // with an older event page during the same refresh.
      if (!terminalPollingComplete(
        state.snapshot,
        state.eventCursor,
        state.fleet,
        state.adaptive,
        state.collaboration
      )) refresh();
    }, POLL_MS);
  }

  start();
})();
