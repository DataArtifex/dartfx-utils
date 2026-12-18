"""Shared two-level metadata validation and quality assurance report models.

This module defines the canonical report contract shared across Data Artifex
metadata toolkits, ``crosswalk-toolkit``, and ``dartfx-fairproxy-api``.

Level 1 (``schema``):
    Base standard syntax, structural, model, JSON Schema, SHACL, or JSON-LD
    expansion validity. Drives ``ValidationSummary.valid``.

Level 2 (``profile``):
    Profile conformance and scored quality rules across dimensions. Errors
    fail ``ValidationSummary.profile_conforms``; warnings lower
    ``ValidationSummary.score`` / ``grade``; infos provide optional enrichment
    guidance.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class ValidationSeverity(StrEnum):
    """Severity tier for a validation or quality assurance issue."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class ValidationLevel(StrEnum):
    """Two-level validation classification."""

    SCHEMA = "schema"
    PROFILE = "profile"


class ValidationIssue(BaseModel):
    """A single validation, conformance, or quality finding."""

    code: str = Field(description="Stable machine-readable rule or constraint identifier.")
    level: ValidationLevel = Field(
        default=ValidationLevel.SCHEMA,
        description="Validation level: 'schema' (Level 1) or 'profile' (Level 2).",
    )
    severity: ValidationSeverity = Field(
        default=ValidationSeverity.ERROR,
        description="Issue severity: 'error', 'warning', or 'info'.",
    )
    message: str = Field(description="Human-readable description of the issue.")
    location: str = Field(
        default="#",
        description="Path or node location (JSONPath, XPath, RDF focusNode+path, or '#').",
    )
    dimension: str = Field(default="general", description="Quality or validation dimension key.")
    remediation: str | None = Field(default=None, description="Actionable guidance to resolve the issue.")
    engine: str = Field(
        default="validator",
        description="Validator engine that produced this issue (e.g. 'pydantic', 'pyshacl', 'jsonschema').",
    )
    occurrences: int = Field(
        default=1,
        ge=1,
        description="Number of occurrences represented by this issue when grouped/capped.",
    )


class DimensionScore(BaseModel):
    """Quality score summary for a single profile dimension."""

    dimension: str
    label: str
    score: float = 100.0
    status: Literal["pass", "review", "action_needed"] = "pass"
    passed_checks: int = 0
    total_checks: int = 0


class ValidationSummary(BaseModel):
    """Aggregate pass/fail and scoring summary for a validation report."""

    valid: bool = True
    profile_conforms: bool | None = None
    score: float | None = None
    grade: str | None = None
    status: Literal["pass", "warning", "fail"] = "pass"
    errors_count: int = 0
    warnings_count: int = 0
    infos_count: int = 0
    suppressed_count: int = 0


def calculate_quality_grade(score: float) -> tuple[str, Literal["pass", "warning", "fail"]]:
    """Return ``(grade, status)`` for a quality score between 0.0 and 100.0."""
    if score >= 80.0:
        return "A", "pass"
    if score >= 65.0:
        return "B", "pass"
    if score >= 50.0:
        return "C", "warning"
    if score >= 35.0:
        return "D", "warning"
    return "F", "fail"


def dimension_status_from_score(score: float) -> Literal["pass", "review", "action_needed"]:
    """Return dimension status label for a score between 0.0 and 100.0."""
    if score >= 80.0:
        return "pass"
    if score >= 50.0:
        return "review"
    return "action_needed"


def _normalize_severity(value: ValidationSeverity | str) -> ValidationSeverity:
    """Normalize a severity enum or string ('error', 'warning', 'info') to ValidationSeverity."""
    if isinstance(value, ValidationSeverity):
        return value
    raw = str(value).strip().lower()
    for sev in ValidationSeverity:
        if sev.value == raw:
            return sev
    raise ValueError(f"Unsupported validation severity level: '{value}'. Expected 'error', 'warning', or 'info'.")


def cap_and_group_issues(
    issues: list[ValidationIssue],
    *,
    max_issues: int = 200,
    max_per_rule: int = 10,
    min_severity: ValidationSeverity | str = ValidationSeverity.WARNING,
) -> tuple[list[ValidationIssue], int]:
    """Group identical issues, filter by ``min_severity``, and cap total / per-rule volume.

    Returns ``(capped_issues, suppressed_count)`` where ``suppressed_count`` is
    the number of individual occurrences omitted beyond ``max_per_rule`` or
    ``max_issues``.
    """
    if not issues:
        return [], 0

    severity_order = {
        ValidationSeverity.ERROR: 0,
        ValidationSeverity.WARNING: 1,
        ValidationSeverity.INFO: 2,
    }
    threshold = severity_order[_normalize_severity(min_severity)]

    # First merge exact duplicates (code, level, severity, message, location)
    deduped: dict[tuple[str, str, str, str, str], ValidationIssue] = {}
    for issue in issues:
        if severity_order.get(issue.severity, 9) > threshold:
            continue
        key = (issue.code, issue.level.value, issue.severity.value, issue.message, issue.location)
        if key in deduped:
            existing = deduped[key]
            existing.occurrences += issue.occurrences
        else:
            deduped[key] = issue.model_copy(deep=True)

    # Sort errors first, then warnings, then infos; schema before profile
    level_order = {
        ValidationLevel.SCHEMA: 0,
        ValidationLevel.PROFILE: 1,
    }
    ordered = sorted(
        deduped.values(),
        key=lambda i: (severity_order.get(i.severity, 9), level_order.get(i.level, 9), i.code, i.location),
    )

    kept: list[ValidationIssue] = []
    per_rule_counts: dict[str, int] = defaultdict(int)
    per_rule_last: dict[str, ValidationIssue] = {}
    suppressed = 0

    for issue in ordered:
        if max_per_rule > 0 and per_rule_counts[issue.code] >= max_per_rule:
            # Roll occurrences into the last kept issue for this rule if possible
            suppressed += issue.occurrences
            if issue.code in per_rule_last:
                per_rule_last[issue.code].occurrences += issue.occurrences
            continue

        if max_issues > 0 and len(kept) >= max_issues:
            suppressed += issue.occurrences
            continue

        kept.append(issue)
        per_rule_counts[issue.code] += 1
        per_rule_last[issue.code] = issue

    return kept, suppressed


def _compute_summary_from_issues(
    all_issues: list[ValidationIssue],
    *,
    suppressed_count: int = 0,
    strict: bool = False,
    include_profile: bool = True,
    score: float | None = None,
    grade: str | None = None,
) -> ValidationSummary:
    """Compute a ``ValidationSummary`` from the full un-capped issue list."""
    errors_count = sum(i.occurrences for i in all_issues if i.severity == ValidationSeverity.ERROR)
    warnings_count = sum(i.occurrences for i in all_issues if i.severity == ValidationSeverity.WARNING)
    infos_count = sum(i.occurrences for i in all_issues if i.severity == ValidationSeverity.INFO)

    schema_errors = sum(
        1 for i in all_issues if i.level == ValidationLevel.SCHEMA and i.severity == ValidationSeverity.ERROR
    )
    schema_warnings = sum(
        1 for i in all_issues if i.level == ValidationLevel.SCHEMA and i.severity == ValidationSeverity.WARNING
    )
    valid = schema_errors == 0 and (not strict or schema_warnings == 0)

    profile_conforms: bool | None = None
    if include_profile:
        profile_errors = sum(
            1 for i in all_issues if i.level == ValidationLevel.PROFILE and i.severity == ValidationSeverity.ERROR
        )
        profile_warnings = sum(
            1 for i in all_issues if i.level == ValidationLevel.PROFILE and i.severity == ValidationSeverity.WARNING
        )
        profile_conforms = profile_errors == 0 and (not strict or profile_warnings == 0)

    computed_score = score
    computed_grade = grade
    status: Literal["pass", "warning", "fail"]

    if computed_score is not None:
        computed_score = round(max(0.0, min(100.0, computed_score)), 2)
        g, s = calculate_quality_grade(computed_score)
        computed_grade = computed_grade or g
        if not valid or (profile_conforms is False):
            status = "fail"
        else:
            status = s
    else:
        if not valid or (profile_conforms is False):
            status = "fail"
        elif warnings_count > 0:
            status = "warning"
        else:
            status = "pass"

    return ValidationSummary(
        valid=valid,
        profile_conforms=profile_conforms,
        score=computed_score,
        grade=computed_grade,
        status=status,
        errors_count=errors_count,
        warnings_count=warnings_count,
        infos_count=infos_count,
        suppressed_count=suppressed_count,
    )


def _format_markdown_issues_table(issues: list[ValidationIssue], *, max_rows: int = 200) -> list[str]:
    """Render a compact Markdown table of validation issues."""
    lines = [
        "| Severity | Level | Code | Location | Message |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for issue in issues[:max_rows]:
        occ = f" *(×{issue.occurrences})*" if issue.occurrences > 1 else ""
        msg = issue.message.replace("|", "\\|").replace("\n", " ").strip()
        loc = issue.location.replace("|", "\\|").replace("\n", " ").strip()
        if issue.remediation:
            rem = issue.remediation.replace("|", "\\|").replace("\n", " ").strip()
            msg = f"{msg} — *Fix: {rem}*"
        lines.append(f"| `{issue.severity.value}` | `{issue.level.value}` | `{issue.code}` | `{loc}` | {msg}{occ} |")
    if len(issues) > max_rows:
        lines.append(f"| ... | ... | ... | ... | *{len(issues) - max_rows} additional issues omitted* |")
    return lines


class ValidationReport(BaseModel):
    """Canonical two-level validation and quality assurance report."""

    spec: str = Field(description="Canonical specification reference (e.g. 'dcat@3.0:ap-hvd', 'cdif@2.0').")
    profile: str | None = Field(default=None, description="Evaluated profile identifier, if applicable.")
    generated_at: str = Field(
        default_factory=lambda: datetime.now(tz=UTC).isoformat(),
        description="ISO-8601 UTC timestamp when the report was generated.",
    )
    duration_ms: float | None = Field(default=None, description="Validation execution time in milliseconds.")
    truncated: bool = Field(default=False, description="True if input scope (e.g. variables) was capped.")
    truncation_note: str | None = Field(default=None, description="Explanation when truncated=True.")
    summary: ValidationSummary = Field(default_factory=ValidationSummary)
    dimensions: dict[str, DimensionScore] = Field(default_factory=dict)
    issues: list[ValidationIssue] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_issues(
        cls,
        *,
        spec: str,
        issues: list[ValidationIssue],
        profile: str | None = None,
        dimensions: dict[str, DimensionScore] | None = None,
        strict: bool = False,
        include_profile: bool = True,
        score: float | None = None,
        grade: str | None = None,
        max_issues: int = 200,
        max_per_rule: int = 10,
        min_severity: ValidationSeverity | str = ValidationSeverity.WARNING,
        duration_ms: float | None = None,
        truncated: bool = False,
        truncation_note: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ValidationReport:
        """Build a ``ValidationReport`` from raw issues, computing summary & capping volume."""
        capped, suppressed = cap_and_group_issues(
            issues,
            max_issues=max_issues,
            max_per_rule=max_per_rule,
            min_severity=min_severity,
        )
        summary = _compute_summary_from_issues(
            issues,
            suppressed_count=suppressed,
            strict=strict,
            include_profile=include_profile,
            score=score,
            grade=grade,
        )
        return cls(
            spec=spec,
            profile=profile,
            duration_ms=round(duration_ms, 2) if duration_ms is not None else None,
            truncated=truncated,
            truncation_note=truncation_note,
            summary=summary,
            dimensions=dict(dimensions or {}),
            issues=capped,
            metadata=dict(metadata or {}),
        )

    def to_json(self, indent: int = 2) -> str:
        """Serialize the report to JSON."""
        return self.model_dump_json(indent=indent)

    def to_markdown(self) -> str:
        """Render the report as human-readable Markdown."""
        s = self.summary
        title = f"# Validation Report: `{self.spec}`"
        if self.profile:
            title += f" (profile: `{self.profile}`)"

        lines: list[str] = [title, ""]

        if self.truncated:
            note = self.truncation_note or "Input scope was capped before validation."
            lines.extend([f"> **Warning (Truncated):** {note}", ""])

        lines.extend(
            [
                "## Summary",
                "",
                f"- **Schema Valid (Level 1):** `{'Yes' if s.valid else 'No'}`",
            ]
        )
        if s.profile_conforms is not None:
            lines.append(f"- **Profile Conforms (Level 2):** `{'Yes' if s.profile_conforms else 'No'}`")
        if s.score is not None:
            grade_text = f"**{s.grade}** " if s.grade else ""
            lines.append(f"- **Quality Score:** {grade_text}(`{s.score:.1f}%`)")
        lines.append(f"- **Status:** `{s.status}`")
        lines.append(
            f"- **Issues:** errors=`{s.errors_count}`, warnings=`{s.warnings_count}`, infos=`{s.infos_count}`"
            + (f" (suppressed=`{s.suppressed_count}`)" if s.suppressed_count else "")
        )
        if self.duration_ms is not None:
            lines.append(f"- **Duration:** `{self.duration_ms:.1f} ms`")

        engines = self.metadata.get("engines_run")
        if isinstance(engines, list) and engines:
            lines.append("- **Engines:** " + ", ".join(f"`{e}`" for e in engines))

        if self.dimensions:
            lines.extend(
                [
                    "",
                    "## Dimensions",
                    "",
                    "| Dimension | Score | Checks | Status |",
                    "| :--- | ---: | ---: | :--- |",
                ]
            )
            for dim in self.dimensions.values():
                lines.append(
                    f"| {dim.label} | {dim.score:.1f}% | {dim.passed_checks}/{dim.total_checks} | `{dim.status}` |"
                )

        if self.issues:
            lines.extend(["", "## Issues", ""])
            lines.extend(_format_markdown_issues_table(self.issues))
        else:
            lines.extend(["", "## Issues", "", "No issues found."])

        lines.append("")
        return "\n".join(lines)


class MultiSpecValidationReport(BaseModel):
    """Aggregated validation report across multiple target specifications for one dataset."""

    subject: str | None = Field(default=None, description="Dataset URI or identifier being validated.")
    generated_at: str = Field(
        default_factory=lambda: datetime.now(tz=UTC).isoformat(),
        description="ISO-8601 UTC timestamp when the report was generated.",
    )
    duration_ms: float | None = Field(default=None, description="Total elapsed wall-clock time in milliseconds.")
    reports: dict[str, ValidationReport] = Field(default_factory=dict)

    def to_json(self, indent: int = 2) -> str:
        """Serialize the multi-spec report to JSON."""
        return self.model_dump_json(indent=indent)

    def to_markdown(self) -> str:
        """Render a summary matrix followed by per-specification Markdown reports."""
        heading = "# Multi-Standard Validation Report"
        if self.subject:
            heading += f": `{self.subject}`"
        lines: list[str] = [heading, ""]
        if self.duration_ms is not None:
            lines.extend([f"- **Total Duration:** `{self.duration_ms:.1f} ms`", ""])

        lines.extend(
            [
                "| Specification | Profile | Schema Valid | Profile Conforms | Score | Errors | Warnings | Status |",
                "| :--- | :--- | :---: | :---: | :---: | ---: | ---: | :--- |",
            ]
        )
        for key, rep in self.reports.items():
            s = rep.summary
            valid_txt = "Yes" if s.valid else "No"
            conf_txt = "—" if s.profile_conforms is None else ("Yes" if s.profile_conforms else "No")
            score_txt = f"{s.grade or ''} ({s.score:.1f}%)".strip() if s.score is not None else "—"
            lines.append(
                f"| `{key}` | `{rep.profile or '—'}` | {valid_txt} | {conf_txt} | {score_txt} "
                f"| {s.errors_count} | {s.warnings_count} | `{s.status}` |"
            )

        for key, rep in self.reports.items():
            lines.extend(["", "---", "", rep.to_markdown()])
            if not key:
                continue

        return "\n".join(lines)


def parse_shacl_results_graph(
    results_graph: Any,
    *,
    level: ValidationLevel = ValidationLevel.SCHEMA,
    engine: str = "pyshacl",
    code_prefix: str = "shacl",
    max_issues: int = 200,
) -> list[ValidationIssue]:
    """Extract structured ``ValidationIssue`` items from a pySHACL ``results_graph``.

    Imports ``rdflib`` lazily so ``dartfx-utils`` keeps only ``pydantic`` as a
    hard runtime dependency.
    """
    if results_graph is None:
        return []

    from rdflib import RDF
    from rdflib.namespace import SH

    severity_map: dict[Any, ValidationSeverity] = {
        SH.Violation: ValidationSeverity.ERROR,
        SH.Warning: ValidationSeverity.WARNING,
        SH.Info: ValidationSeverity.INFO,
    }

    issues: list[ValidationIssue] = []
    for result_node in results_graph.subjects(RDF.type, SH.ValidationResult):
        raw_sev = results_graph.value(result_node, SH.resultSeverity)
        severity = severity_map.get(raw_sev, ValidationSeverity.ERROR)

        focus = results_graph.value(result_node, SH.focusNode)
        path = results_graph.value(result_node, SH.resultPath)
        message_node = results_graph.value(result_node, SH.resultMessage)
        component = results_graph.value(result_node, SH.sourceConstraintComponent)

        location_parts: list[str] = []
        if focus is not None:
            location_parts.append(str(focus))
        if path is not None:
            location_parts.append(str(path))
        location = " -> ".join(location_parts) if location_parts else "#"

        comp_name = str(component).rsplit("#", 1)[-1].rsplit("/", 1)[-1] if component is not None else "violation"
        code = f"{code_prefix}.{comp_name}"
        message = str(message_node) if message_node is not None else f"SHACL constraint violation: {comp_name}"

        issues.append(
            ValidationIssue(
                code=code,
                level=level,
                severity=severity,
                message=message,
                location=location,
                dimension="shacl",
                engine=engine,
            )
        )
        if max_issues > 0 and len(issues) >= max_issues * 5:
            # Hard safety cap before downstream grouping/deduplication
            break

    return issues
