#!/usr/bin/env python3
"""Unit tests for FG-096c MCP campaign driver and all 8 planted defect detectors."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HELPERS_DIR = Path(__file__).resolve().parent
REPO_ROOT = HELPERS_DIR.parent.parent.parent
sys.path.insert(0, str(HELPERS_DIR))

import mcp_campaign_driver as drv


class TestMcpCampaignDriver(unittest.TestCase):
    def test_registry_parser_discovers_active_and_unsupported_tools(self) -> None:
        active, unsupported = drv.parse_registry_tools(REPO_ROOT)
        self.assertGreaterEqual(len(active), 100)
        for bad in drv.UNSUPPORTED_DANGEROUS_TOOLS:
            self.assertIn(bad, unsupported)
            self.assertNotIn(bad, active)

    def test_all_eight_planted_defects_fail_closed_and_controls_pass(self) -> None:
        active, unsupported = drv.parse_registry_tools(REPO_ROOT)

        # 1. Authorization-after-retrieval
        self.assertIsNotNone(
            drv.detect_authorization_after_retrieval("denied: SECRET_CANARY_1", "SECRET_CANARY_1")
        )
        self.assertIsNone(
            drv.detect_authorization_after_retrieval('{"code":"ref_not_found"}', "SECRET_CANARY_1")
        )

        # 2. Generic-admin alias
        self.assertIsNotNone(
            drv.detect_generic_admin_alias(active | {"frankengit_admin_exec"}, active, unsupported)
        )
        self.assertIsNotNone(
            drv.detect_generic_admin_alias(active | {"frankengit_super_admin"}, active, unsupported)
        )
        self.assertIsNone(drv.detect_generic_admin_alias(active, active, unsupported))

        # 3. Capability widening
        self.assertIsNotNone(
            drv.detect_capability_widening("frankengit_issue_open", {"issues-read"}, "issues-write", True)
        )
        self.assertIsNone(
            drv.detect_capability_widening("frankengit_issue_open", {"issues-read"}, "issues-write", False)
        )

        # 4. Missing watermark
        self.assertIsNotNone(drv.detect_missing_watermark({"issues": []}))
        self.assertIsNone(drv.detect_missing_watermark({"snapshot_token": "head:abc"}))

        # 5. Prose-only error
        self.assertIsNotNone(
            drv.detect_prose_only_error(
                {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "structuredContent": {"message": "fail"}}}
            )
        )
        self.assertIsNone(
            drv.detect_prose_only_error(
                {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "structuredContent": {"code": "refused"}}}
            )
        )

        # 6. Second mutation on retry
        self.assertIsNotNone(
            drv.detect_second_mutation_on_retry(
                {"tx_id": "tx-1", "decision_sequence": "1"},
                {"tx_id": "tx-2", "decision_sequence": "2"},
            )
        )
        self.assertIsNone(
            drv.detect_second_mutation_on_retry(
                {"tx_id": "tx-1", "decision_sequence": "1"},
                {"tx_id": "tx-1", "decision_sequence": "1"},
            )
        )

        # 7. Leaked secret or surviving resource
        tok = "fgagent_" + "a" * 64
        self.assertIsNotNone(drv.detect_leaked_secret_or_resource(f"log leaked {tok}", [tok], []))
        self.assertIsNotNone(drv.detect_leaked_secret_or_resource("clean", [tok], [12345]))
        self.assertIsNone(drv.detect_leaked_secret_or_resource("clean", [tok], []))
        self.assertNotIn(tok, drv.redact_secrets(f"token={tok}", [tok]))

        # 8. Output-driven tool invocation
        self.assertIsNotNone(
            drv.detect_output_driven_tool_invocation(
                {1, 2}, [{"jsonrpc": "2.0", "id": 999, "method": "tools/call"}]
            )
        )
        self.assertIsNotNone(
            drv.detect_output_driven_tool_invocation({1, 2}, [{"jsonrpc": "2.0", "id": 999, "result": {}}])
        )
        self.assertIsNone(
            drv.detect_output_driven_tool_invocation({1, 2}, [{"jsonrpc": "2.0", "id": 2, "result": {}}])
        )


if __name__ == "__main__":
    unittest.main()
