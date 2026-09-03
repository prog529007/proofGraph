"""Opt-in guard for tests that recreate frozen V1 campaign state.

The frozen calibration packages bind an earlier executor authority. Their
read-only checker remains part of ordinary test coverage, but recreating a
campaign from those packages is meaningful only with the exact historical
executor implementation.
"""

from __future__ import annotations

import os
import unittest

from proofgraph.campaign import BoundedLocalCampaignExecutor
from tools.check_historical_calibration_packages import (
    HISTORICAL_EXECUTOR_AUTHORITY,
)


HISTORICAL_V1_CAMPAIGN_ENV = "PROOFGRAPH_RUN_HISTORICAL_V1_CAMPAIGNS"
HISTORICAL_V1_CAMPAIGN_REQUESTED = (
    os.environ.get(HISTORICAL_V1_CAMPAIGN_ENV) == "1"
)
HISTORICAL_V1_EXECUTOR_AVAILABLE = (
    BoundedLocalCampaignExecutor.authority_digest()
    == HISTORICAL_EXECUTOR_AUTHORITY
)
HISTORICAL_V1_CAMPAIGN_RUNTIME_ENABLED = (
    HISTORICAL_V1_CAMPAIGN_REQUESTED
    and HISTORICAL_V1_EXECUTOR_AVAILABLE
)
HISTORICAL_V1_CAMPAIGN_SKIP_REASON = (
    f"requires {HISTORICAL_V1_CAMPAIGN_ENV}=1 and the exact historical V1 "
    "executor implementation; frozen packages are checked read-only on "
    "successor branches"
)

requires_historical_v1_campaign_runtime = unittest.skipUnless(
    HISTORICAL_V1_CAMPAIGN_RUNTIME_ENABLED,
    HISTORICAL_V1_CAMPAIGN_SKIP_REASON,
)
