from .spss import SPSSFile, SPSSHeader
from .validation import (
    DimensionScore,
    MultiSpecValidationReport,
    ValidationIssue,
    ValidationLevel,
    ValidationReport,
    ValidationSeverity,
    ValidationSummary,
    calculate_quality_grade,
    cap_and_group_issues,
    dimension_status_from_score,
    parse_shacl_results_graph,
)

__all__ = [
    "DimensionScore",
    "MultiSpecValidationReport",
    "SPSSFile",
    "SPSSHeader",
    "ValidationIssue",
    "ValidationLevel",
    "ValidationReport",
    "ValidationSeverity",
    "ValidationSummary",
    "calculate_quality_grade",
    "cap_and_group_issues",
    "dimension_status_from_score",
    "hello",
    "parse_shacl_results_graph",
]


def hello(name: str = "World") -> str:
    """Return a greeting."""
    return f"Hello, {name}!"
