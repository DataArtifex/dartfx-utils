"""Tests for shared validation report models and helpers."""

from __future__ import annotations

import json

from dartfx.utils.validation import (
    DimensionScore,
    MultiSpecValidationReport,
    ValidationIssue,
    ValidationLevel,
    ValidationReport,
    ValidationSeverity,
    calculate_quality_grade,
    cap_and_group_issues,
)


def test_calculate_quality_grade() -> None:
    assert calculate_quality_grade(95.0) == ("A", "pass")
    assert calculate_quality_grade(80.0) == ("A", "pass")
    assert calculate_quality_grade(70.0) == ("B", "pass")
    assert calculate_quality_grade(55.0) == ("C", "warning")
    assert calculate_quality_grade(40.0) == ("D", "warning")
    assert calculate_quality_grade(10.0) == ("F", "fail")


def test_cap_and_group_issues_dedup_and_cap() -> None:
    issues = [
        ValidationIssue(
            code="var.missing_label",
            level=ValidationLevel.PROFILE,
            severity=ValidationSeverity.WARNING,
            message="Variable lacks label",
            location=f"var_{i}",
        )
        for i in range(15)
    ]
    # Add an exact duplicate
    issues.append(issues[0].model_copy())

    capped, suppressed = cap_and_group_issues(issues, max_issues=20, max_per_rule=5)
    assert len(capped) == 5
    assert suppressed == 10
    assert sum(i.occurrences for i in capped) == 16


def test_validation_report_from_issues_and_renderers() -> None:
    issues = [
        ValidationIssue(
            code="schema.missing_title",
            level=ValidationLevel.SCHEMA,
            severity=ValidationSeverity.ERROR,
            message="Missing title",
            location="$.title",
            remediation="Add a dataset title.",
            engine="pydantic",
        ),
        ValidationIssue(
            code="profile.missing_license",
            level=ValidationLevel.PROFILE,
            severity=ValidationSeverity.WARNING,
            message="Missing license",
            location="$.license",
            dimension="rights",
            engine="profile-rule",
        ),
    ]
    dims = {
        "rights": DimensionScore(
            dimension="rights",
            label="Rights & License",
            score=50.0,
            status="review",
            passed_checks=1,
            total_checks=2,
        )
    }
    report = ValidationReport.from_issues(
        spec="dcat@3.0:ap-hvd",
        profile="ap-hvd",
        issues=issues,
        dimensions=dims,
        score=75.0,
        duration_ms=12.34,
        truncated=True,
        truncation_note="Capped at 250 variables.",
        metadata={"engines_run": ["pydantic", "pyshacl"]},
    )

    assert report.summary.valid is False
    assert report.summary.profile_conforms is True
    assert report.summary.errors_count == 1
    assert report.summary.warnings_count == 1
    assert report.summary.grade == "B"
    assert report.summary.status == "fail"

    parsed = json.loads(report.to_json())
    assert parsed["spec"] == "dcat@3.0:ap-hvd"
    assert parsed["truncated"] is True

    md = report.to_markdown()
    assert "# Validation Report: `dcat@3.0:ap-hvd`" in md
    assert "Warning (Truncated)" in md
    assert "Rights & License" in md
    assert "`schema.missing_title`" in md
    assert "Fix: Add a dataset title." in md


def test_multi_spec_validation_report_markdown() -> None:
    r1 = ValidationReport.from_issues(spec="dcat@3.0:ap-hvd", profile="ap-hvd", issues=[], score=92.0)
    r2 = ValidationReport.from_issues(
        spec="croissant@1.1",
        issues=[
            ValidationIssue(
                code="mlc.error",
                level=ValidationLevel.SCHEMA,
                severity=ValidationSeverity.ERROR,
                message="Bad field",
            )
        ],
    )
    multi = MultiSpecValidationReport(
        subject="socrata://data.example.org/abcd-1234",
        duration_ms=42.0,
        reports={"dcat:ap-hvd": r1, "croissant@1.1": r2},
    )
    md = multi.to_markdown()
    assert "Multi-Standard Validation Report" in md
    assert "`dcat:ap-hvd`" in md
    assert "`croissant@1.1`" in md
    assert json.loads(multi.to_json())["subject"] == "socrata://data.example.org/abcd-1234"
