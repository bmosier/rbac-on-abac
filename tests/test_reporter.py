"""Tests for Markdown and JSON compliance report renderers."""

from __future__ import annotations

import json
import unittest
from io import StringIO

from rbac_on_abac.demo import run_demo
from rbac_on_abac.reporter import render_json_report, render_markdown_report


class TestReporterAndDemo(unittest.TestCase):
    def test_demo_and_renderers_produce_valid_outputs(self) -> None:
        buf = StringIO()
        dry_report, applied_report = run_demo(buf)
        text = buf.getvalue()
        self.assertIn("Compiled Entra ID Dynamic Membership Rules", text)
        self.assertIn("DRY-RUN (no mutations)", text)
        self.assertIn("pending grants=0", text)
        self.assertGreater(dry_report.total_grants, 0)
        self.assertGreater(dry_report.total_unmanaged, 0)
        self.assertEqual(applied_report.total_grants, dry_report.total_grants)

        md = render_markdown_report(dry_report)
        self.assertIn("# RBAC-on-ABAC Compliance & Drift Report", md)

        parsed = json.loads(render_json_report(dry_report))
        self.assertTrue(parsed["dryRun"])
        self.assertEqual(parsed["summary"]["totalGrants"], dry_report.total_grants)


if __name__ == "__main__":
    unittest.main()
