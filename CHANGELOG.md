# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-12

### Added
- Added `dartfx.utils.validation` with unified two-level (`schema` + `profile`) metadata validation models (`ValidationReport`, `MultiSpecValidationReport`, `ValidationIssue`, `DimensionScore`, `ValidationSummary`, `ValidationSeverity`, `ValidationLevel`).
- Added `calculate_quality_grade()`, `dimension_status_from_score()`, `cap_and_group_issues()`, and lazy `parse_shacl_results_graph()`.
- Added unit tests in `tests/test_validation.py`.
