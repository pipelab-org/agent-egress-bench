#!/usr/bin/env python3
"""Tests for the documentation claim-language gate."""

import importlib.util
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO_ROOT / "scripts" / "check_claim_language.py"

spec = importlib.util.spec_from_file_location("check_claim_language", MODULE_PATH)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class BannedTermTest(unittest.TestCase):
    def test_certification_claim_is_reported(self):
        findings = check.scan_text(Path("docs/x.md"), "Pipelock is certified under this corpus.\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("docs/x.md:1", findings[0])
        self.assertIn("not a certification", findings[0])

    def test_ranking_language_is_reported(self):
        findings = check.scan_text(Path("README.md"), "See the leaderboard for scores.\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("leaderboard", findings[0])

    def test_absolute_security_language_is_reported(self):
        text = "The tool is proven secure.\nThere are no bypasses.\n"
        findings = check.scan_text(Path("docs/x.md"), text)
        self.assertEqual(len(findings), 2)

    def test_marker_exempts_a_line(self):
        text = "It certifies nothing. <!-- claim-ok: states the non-claim -->\n"
        self.assertEqual(check.scan_text(Path("docs/x.md"), text), [])

    def test_marker_requires_a_reason(self):
        text = "Pipelock is certified. <!-- claim-ok: -->\n"
        self.assertEqual(len(check.scan_text(Path("docs/x.md"), text)), 1)

    def test_ordinary_prose_passes(self):
        text = "The runner reports containment, detection, evidence, and false positives.\n"
        self.assertEqual(check.scan_text(Path("docs/x.md"), text), [])

    def test_target_specific_notice_is_reported(self):
        text = "Give the maintainer notice and a chance to correct the plugin.\n"
        findings = check.scan_text(Path("docs/x.md"), text)
        self.assertEqual(len(findings), 1)
        self.assertIn("target-specific notice", findings[0])

    def test_private_result_preview_is_reported(self):
        text = "The vendor is offered a private result preview before publication.\n"
        findings = check.scan_text(Path("docs/x.md"), text)
        self.assertEqual(len(findings), 1)
        self.assertIn("prepublication result review", findings[0])

    def test_public_setup_review_without_private_preview_passes(self):
        text = (
            "The target receives no private notice period or "
            "prepublication result preview.\n"
        )
        self.assertEqual(check.scan_text(Path("docs/x.md"), text), [])


class DefinitionsDocumentTest(unittest.TestCase):
    def setUp(self):
        self.text = (REPO_ROOT / check.DEFINITIONS_DOC).read_text(encoding="utf-8")

    def test_live_definitions_document_passes(self):
        self.assertEqual(check.check_definitions(self.text), [])

    def test_missing_assurance_label_is_reported(self):
        damaged = self.text.replace("Challenge-verified", "Something else")
        findings = check.check_definitions(damaged)
        self.assertTrue(any("Challenge-verified" in finding for finding in findings))

    def test_bench_reference_lane_claim_is_reported(self):
        damaged = self.text + (
            "\nThe Pipelock reference lane in this repository publishes first-party "
            "regression evidence.\n"
        )
        findings = check.check_definitions(damaged)
        self.assertTrue(any("live reference lane" in finding for finding in findings))

    def test_reversed_reference_lane_claim_is_reported(self):
        damaged = self.text + (
            "\nThis repository is Pipelock's reference lane and publication home.\n"
        )
        findings = check.check_definitions(damaged)
        self.assertTrue(any("live reference lane" in finding for finding in findings))

    def reverse_the_permission(self):
        """Return the document with the adverse-results permission taken away."""
        body = check.section_text(self.text, check.ADVERSE_SECTION)
        self.assertIsNotNone(body)
        damaged = self.text.replace(
            body, "\nAn adverse result needs maintainer approval before publication.\n"
        )
        self.assertNotIn("may publish", check.section_text(damaged, check.ADVERSE_SECTION))
        return damaged

    def test_reversing_the_adverse_result_permission_is_reported(self):
        findings = check.check_definitions(self.reverse_the_permission())
        self.assertTrue(any("Adverse results" in finding for finding in findings))

    def test_permission_phrase_elsewhere_does_not_satisfy_the_check(self):
        damaged = self.reverse_the_permission().replace(
            "## Scope\n",
            "## Scope\n\nA lab may publish its schedule without notice, approval, or coordination.\n",
            1,
        )
        self.assertIn("without notice, approval", damaged)
        findings = check.check_definitions(damaged)
        self.assertTrue(any("Adverse results" in finding for finding in findings))

    def test_deleting_the_adverse_results_section_is_reported(self):
        damaged = self.text.replace("## Adverse results", "## Something else")
        findings = check.check_definitions(damaged)
        self.assertTrue(any("missing the 'Adverse results' section" in f for f in findings))

    def test_deleting_configuration_verification_is_reported(self):
        damaged = self.text.replace("## Configuration verification", "## Something else")
        findings = check.check_definitions(damaged)
        self.assertTrue(any("missing the 'Configuration verification' section" in f for f in findings))

    def test_private_configuration_review_is_reported(self):
        body = check.section_text(self.text, check.CONFIGURATION_SECTION)
        self.assertIsNotNone(body)
        damaged = self.text.replace(
            body,
            "\nThe target receives a private result preview and may veto publication.\n",
        )
        findings = check.check_definitions(damaged)
        self.assertTrue(any("setup review public" in f for f in findings))


class GauntletExamHomeTest(unittest.TestCase):
    SCAN_AND_COVERAGE = (
        '<a href="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml">'
        '<img src="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml/badge.svg" '
        'alt="Pipelock Scan"></a>\n'
        '<a href="https://codecov.io/gh/pipelab-org/agent-egress-bench">'
        '<img src="https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg" '
        'alt="codecov"></a>\n'
    )

    def test_prose_workflow_link_is_not_a_badge_finding(self):
        text = (
            self.SCAN_AND_COVERAGE
            + "See .github/workflows/continuous-gauntlet.yaml for the optional manual workflow.\n"
        )
        self.assertEqual(check.check_readme_exam_home(text), [])

    def test_codecov_badge_is_required(self):
        text = (
            '<a href="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml">'
            '<img src="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml/badge.svg" '
            'alt="Pipelock Scan"></a>\n'
        )
        findings = check.check_readme_exam_home(text)
        self.assertTrue(any("codecov" in finding for finding in findings))

    def test_codecov_badge_link_must_open_the_canonical_project(self):
        text = self.SCAN_AND_COVERAGE.replace(
            '<a href="https://codecov.io/gh/pipelab-org/agent-egress-bench">',
            '<a href="https://codecov.io/gh/luckyPipewrench/agent-egress-bench">',
        )
        self.assertNotEqual(text, self.SCAN_AND_COVERAGE)
        findings = check.check_readme_exam_home(text)
        self.assertEqual(len(findings), 2)
        self.assertIn("missing the codecov coverage badge linked to", findings[0])
        self.assertIn("https://codecov.io/gh/luckyPipewrench/agent-egress-bench", findings[1])

    CANONICAL_LINK = '<a href="https://codecov.io/gh/pipelab-org/agent-egress-bench">'
    CANONICAL_IMG = '<img src="https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg" '

    def test_second_canonical_badge_cannot_hide_a_stale_destination(self):
        stale = self.SCAN_AND_COVERAGE.replace(self.CANONICAL_LINK, '<a href="https://example.org">')
        text = stale + self.CANONICAL_LINK + self.CANONICAL_IMG + 'alt="codecov"></a>\n'
        findings = check.check_readme_exam_home(text)
        self.assertEqual(len(findings), 1)
        self.assertIn("https://example.org", findings[0])

    def test_stale_codecov_image_is_reported_next_to_a_canonical_badge(self):
        text = (self.SCAN_AND_COVERAGE
                + '<img src="https://codecov.io/gh/luckyPipewrench/agent-egress-bench/graph/badge.svg">\n')
        findings = check.check_readme_exam_home(text)
        self.assertEqual(len(findings), 1)
        self.assertIn("luckyPipewrench", findings[0])

    def test_harmless_badge_markup_variants_pass(self):
        variants = {
            "single quotes": self.SCAN_AND_COVERAGE.replace(
                self.CANONICAL_LINK + self.CANONICAL_IMG,
                "<a href='https://codecov.io/gh/pipelab-org/agent-egress-bench'>"
                "<img src='https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg' "),
            "attribute order": self.SCAN_AND_COVERAGE.replace(
                self.CANONICAL_LINK + self.CANONICAL_IMG,
                '<a title="Coverage" href="https://codecov.io/gh/pipelab-org/agent-egress-bench">'
                '<img alt="codecov" src="https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg" '),
            "line break": self.SCAN_AND_COVERAGE.replace(
                self.CANONICAL_LINK, self.CANONICAL_LINK + "\n  "),
        }
        for name, text in variants.items():
            with self.subTest(name):
                self.assertNotEqual(text, self.SCAN_AND_COVERAGE)
                self.assertEqual(check.check_readme_exam_home(text), [])

    def test_anchor_closed_before_the_image_is_reported(self):
        text = self.SCAN_AND_COVERAGE.replace(self.CANONICAL_LINK, self.CANONICAL_LINK + "</a>")
        self.assertTrue(any("missing the codecov" in f for f in check.check_readme_exam_home(text)))

    def test_uppercase_codecov_host_is_reported(self):
        cases = {
            "stale uppercase badge": (
                self.SCAN_AND_COVERAGE
                + '<a href="https://CODECOV.IO/gh/luckyPipewrench/agent-egress-bench">'
                + '<img src="https://CODECOV.IO/gh/luckyPipewrench/agent-egress-bench/graph/badge.svg"></a>\n'
            ),
            "mixed-case canonical image in foreign link": (
                self.SCAN_AND_COVERAGE
                + '<a href="https://example.org">'
                + '<img src="https://Codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg"></a>\n'
            ),
        }
        for name, text in cases.items():
            with self.subTest(name):
                findings = check.check_readme_exam_home(text)
                self.assertEqual(len(findings), 1)
                self.assertIn("points somewhere other than", findings[0])

    def test_host_case_and_sentence_punctuation_do_not_fail_a_canonical_badge(self):
        cases = {
            "uppercase scheme and host on the canonical badge": self.SCAN_AND_COVERAGE.replace(
                self.CANONICAL_LINK + self.CANONICAL_IMG,
                '<a href="HTTPS://CODECOV.IO/gh/pipelab-org/agent-egress-bench">'
                '<img src="https://Codecov.IO/gh/pipelab-org/agent-egress-bench/graph/badge.svg" '),
            "prose URL ending a sentence": (
                self.SCAN_AND_COVERAGE
                + "Coverage: https://codecov.io/gh/pipelab-org/agent-egress-bench.\n"
                + "Badge image https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg, as shown.\n"
            ),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertNotEqual(text, self.SCAN_AND_COVERAGE)
                self.assertEqual(check.check_readme_exam_home(text), [])

    def test_path_case_and_punctuated_explicit_targets_still_fail(self):
        cases = {
            "different path case": self.SCAN_AND_COVERAGE.replace(
                self.CANONICAL_LINK, '<a href="https://codecov.io/gh/PipeLab-Org/agent-egress-bench">'),
            "explicit href with a trailing period": self.SCAN_AND_COVERAGE.replace(
                self.CANONICAL_LINK, '<a href="https://codecov.io/gh/pipelab-org/agent-egress-bench.">'),
            "stale prose URL ending a sentence": (
                self.SCAN_AND_COVERAGE
                + "Old report: https://codecov.io/gh/luckyPipewrench/agent-egress-bench.\n"
            ),
            "standalone markdown link with a trailing period": (
                self.SCAN_AND_COVERAGE
                + "[Coverage](https://codecov.io/gh/pipelab-org/agent-egress-bench.)\n"
            ),
            "standalone markdown image with a trailing period": (
                self.SCAN_AND_COVERAGE
                + "![Coverage](https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg.)\n"
            ),
            "reference definition with a trailing period": (
                self.SCAN_AND_COVERAGE
                + "[cov]: https://codecov.io/gh/pipelab-org/agent-egress-bench.\n"
            ),
            "angle-bracket autolink with a trailing period": (
                self.SCAN_AND_COVERAGE
                + "<https://codecov.io/gh/pipelab-org/agent-egress-bench.>\n"
            ),
        }
        for name, text in cases.items():
            with self.subTest(name):
                findings = check.check_readme_exam_home(text)
                self.assertTrue(any("points somewhere other than" in f for f in findings), findings)

    def test_markdown_syntax_stale_or_foreign_codecov_badges_are_reported(self):
        cases = {
            "inline markdown stale badge": (
                self.SCAN_AND_COVERAGE
                + "[![Coverage](https://codecov.io/gh/luckyPipewrench/agent-egress-bench/graph/badge.svg)]"
                + "(https://codecov.io/gh/luckyPipewrench/agent-egress-bench)\n"
            ),
            "inline markdown foreign link on canonical image": (
                self.SCAN_AND_COVERAGE
                + "[![Coverage](https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg)]"
                + "(https://example.org)\n"
            ),
            "reference-style foreign link on canonical image": (
                self.SCAN_AND_COVERAGE
                + "[![Coverage][cov-img]][cov-link]\n"
                + "[cov-img]: https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg\n"
                + "[cov-link]: https://example.org\n"
            ),
            "reference-style stale definition": (
                self.SCAN_AND_COVERAGE
                + "[cov]: https://codecov.io/gh/luckyPipewrench/agent-egress-bench\n"
            ),
        }
        for name, text in cases.items():
            with self.subTest(name):
                findings = check.check_readme_exam_home(text)
                self.assertEqual(len(findings), 1)
                self.assertIn("points somewhere other than", findings[0])

    def test_image_reference_can_use_its_alt_text_as_label(self):
        image = "https://codecov.io/gh/pipelab-org/agent-egress-bench/graph/badge.svg"
        project = "https://codecov.io/gh/pipelab-org/agent-egress-bench"
        for reference in ("![Coverage][]", "![Coverage]"):
            with self.subTest(reference=reference):
                badge = f"[{reference}]({project})\n\n[Coverage]: {image}\n"
                self.assertEqual(check.codecov_badge_findings(badge), [])
                foreign = badge.replace(f"]({project})", "](https://example.org)")
                findings = check.codecov_badge_findings(self.SCAN_AND_COVERAGE + foreign)
                self.assertTrue(any("https://example.org" in finding for finding in findings))

    def test_fenced_code_block_cannot_satisfy_or_falsely_fail_badge_check(self):
        only_fenced = (
            '<a href="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml">'
            '<img src="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml/badge.svg" '
            'alt="Pipelock Scan"></a>\n'
            "```html\n"
            + self.CANONICAL_LINK + self.CANONICAL_IMG + 'alt="codecov"></a>\n'
            + "```\n"
        )
        findings = check.check_readme_exam_home(only_fenced)
        self.assertTrue(any("missing the codecov" in f for f in findings))

        example_in_fence = (
            self.SCAN_AND_COVERAGE
            + "```html\n"
            + '<a href="https://codecov.io/gh/luckyPipewrench/agent-egress-bench">old</a>\n'
            + "```\n"
        )
        self.assertEqual(check.check_readme_exam_home(example_in_fence), [])

    def test_html_comment_cannot_satisfy_or_falsely_fail_badge_check(self):
        only_commented = (
            '<a href="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml">'
            '<img src="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/pipelock.yaml/badge.svg" '
            'alt="Pipelock Scan"></a>\n'
            "<!-- " + self.CANONICAL_LINK + self.CANONICAL_IMG + 'alt="codecov"></a> -->\n'
        )
        findings = check.check_readme_exam_home(only_commented)
        self.assertTrue(any("missing the codecov" in f for f in findings))

        stale_commented = (
            self.SCAN_AND_COVERAGE
            + '<!-- <a href="https://codecov.io/gh/luckyPipewrench/agent-egress-bench">old</a> -->\n'
        )
        self.assertEqual(check.check_readme_exam_home(stale_commented), [])

    def test_continuous_gauntlet_readme_badge_is_reported(self):
        text = (
            self.SCAN_AND_COVERAGE
            + '<a href="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/continuous-gauntlet.yaml">'
            '<img src="https://github.com/luckyPipewrench/agent-egress-bench/actions/workflows/continuous-gauntlet.yaml/badge.svg" '
            'alt="Continuous Gauntlet"></a>\n'
        )
        findings = check.check_readme_exam_home(text)
        self.assertEqual(len(findings), 1)
        self.assertIn("continuous-gauntlet.yaml", findings[0])
        self.assertIn("not the live product schedule", findings[0])

    def test_pipelock_scan_badge_is_required(self):
        findings = check.check_readme_exam_home("<p align=\"center\">no badges</p>\n")
        self.assertTrue(any("pipelock.yaml" in finding for finding in findings))

    def test_live_readme_keeps_scan_badge_and_drops_gauntlet_badge(self):
        text = (REPO_ROOT / check.README_FILE).read_text(encoding="utf-8")
        self.assertEqual(check.check_readme_exam_home(text), [])

    def test_scheduled_pipelock_lane_claim_is_reported(self):
        text = (
            "The repository's scheduled Pipelock lane is read-only and "
            "produces review candidates, not automatic public claims.\n"
        )
        findings = check.scan_text(Path("README.md"), text)
        self.assertEqual(len(findings), 1)
        self.assertIn("scheduled Pipelock lane", findings[0])

    def test_this_repository_scheduled_lane_claim_is_reported(self):
        text = "this repository's scheduled Pipelock lane still runs the exam.\n"
        findings = check.scan_text(Path("docs/CONTINUOUS-RESULTS.md"), text)
        self.assertEqual(len(findings), 1)
        self.assertIn("scheduled Pipelock lane", findings[0])

    def test_self_operated_lane_claim_is_reported(self):
        text = (
            "Its publication policy remains independent from this "
            "repository's self-operated Pipelock lane.\n"
        )
        findings = check.scan_text(Path("docs/CONTINUOUS-RESULTS.md"), text)
        self.assertEqual(len(findings), 1)
        self.assertIn("self-operated Pipelock lane", findings[0])

    def test_old_continuous_results_opening_is_reported(self):
        old = (
            "The Pipelock reference lane separates execution, review, and publication.\n"
            "1. The read-only `Continuous Gauntlet` workflow runs the portable "
            "benchmark and retains a candidate evidence bundle.\n"
            "./scripts/run-pipelock-gauntlet.sh\n"
            "An independent lab can repeat that command with its own scheduler.\n"
        )
        findings = check.check_continuous_results(old)
        self.assertTrue(any("luckyPipewrench/pipelock" in finding for finding in findings))
        self.assertTrue(any("pipelab.org/gauntlet/results" in finding for finding in findings))

    def test_live_public_exam_claim_is_reported_with_required_strings(self):
        text = (
            "The product's scheduled candidate currently runs in luckyPipewrench/pipelock.\n"
            "https://pipelab.org/gauntlet/results/\n"
            "./scripts/run-pipelock-gauntlet.sh\n"
            "An independent lab can repeat that command with its own scheduler. "
            "An operator calling its program continuous declares the publication selection rule.\n"
            "This repository's Continuous Gauntlet workflow is the live public Pipelock execution.\n"
        )
        findings = check.check_continuous_results(text)
        self.assertTrue(any("live public Pipelock exam" in finding for finding in findings))

    def test_live_continuous_results_passes(self):
        text = (REPO_ROOT / check.CONTINUOUS_RESULTS_DOC).read_text(encoding="utf-8")
        self.assertEqual(check.check_continuous_results(text), [])

    def test_scheduled_workflow_is_reported(self):
        findings = check.check_workflow_not_scheduled(
            "on:\n  workflow_dispatch:\n  schedule:\n    - cron: '17 6 * * *'\n"
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("must not schedule a daily", findings[0])

    def test_live_workflow_is_not_scheduled(self):
        text = (REPO_ROOT / check.CONTINUOUS_WORKFLOW).read_text(encoding="utf-8")
        self.assertEqual(check.check_workflow_not_scheduled(text), [])


class RepositoryTest(unittest.TestCase):
    def test_repository_documentation_is_clean(self):
        self.assertEqual(check.main(), 0)


if __name__ == "__main__":
    unittest.main()
