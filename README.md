# dartfx-utils

[![Development Status](https://img.shields.io/badge/status-early%20release-orange.svg)](https://github.com/DataArtifex/dartfx-utils)
[![Documentation](https://img.shields.io/badge/docs-blue)](https://www.dataartifex.org/dartfx-utils/)
[![Ask DeepWiki](https://img.shields.io/badge/Ask%20DeepWiki-AI%20Docs-5C54E5)](https://deepwiki.com/DataArtifex/dartfx-utils)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![Package Status](https://img.shields.io/badge/PyPI-not%20published-lightgrey)](https://github.com/DataArtifex/dartfx-utils)
[![CI](https://github.com/DataArtifex/dartfx-utils/actions/workflows/test.yml/badge.svg)](https://github.com/DataArtifex/dartfx-utils/actions/workflows/test.yml)
[![Code style: Ruff](https://img.shields.io/badge/code%20style-ruff-261230.svg?logo=ruff&logoColor=D7FF64)](https://github.com/astral-sh/ruff)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://github.com/pre-commit/pre-commit)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE.txt)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](CODE_OF_CONDUCT.md)

**This project is in its early development stages. Stability is not guaranteed, and documentation is limited. We welcome your feedback and contributions.**

## Overview

The purpose of this package it to provide a collection of utility functions and classes that can be used by other packages in the dartfx ecosystem.


## Bootstrapping a New Project

If you are using this repository as a template, run the included rename script to set your project and package names:

```bash
./rename.sh "my-project-name" "my_package_name"
```

2. **Register with DeepWiki**: To ensure your documentation is indexed and discoverable by AI agents, register your new repository at [DeepWiki.com](https://deepwiki.com/).

## Installation

This project recommends using [uv](https://github.com/astral-sh/uv) for fast and reliable Python package management.

### Using uv (Recommended)

To set up the development environment with `uv`:

```bash
# Install dependencies and create virtual environment
uv sync
```

### Using Hatch

You can also use [Hatch](https://hatch.pypa.io/) directly:

```bash
# Run tests
hatch run test

# Enter the default shell
hatch shell
```

### Local Installation

For traditional installation:

```bash
pip install -e .
```


## Development

### Version Management
Versions are managed dynamically in `src/dartfx/dartfx.utils/__about__.py`. You can use `hatch version` to view or bump the version.

### Secret Management
For local development, create a `.env` file in the root directory. This file is git-ignored and can be used to store local API keys or configuration. These are automatically loaded by the test suite.

### Running Tests
```bash
uv run pytest
```

### Building Documentation
```bash
hatch run docs:build
```



## Usage

...

## Roadmap

...

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines and information on how to get started.

## Unified Validation Models (`dartfx.utils.validation`)

Provides the shared two-level metadata validation contract used across the Data Artifex ecosystem:

- `ValidationReport`, `MultiSpecValidationReport`, `ValidationIssue`, `DimensionScore`, `ValidationSummary`
- `ValidationSeverity` (`error`, `warning`, `info`) and `ValidationLevel` (`schema`, `profile`)
- `calculate_quality_grade()`, `dimension_status_from_score()`, `cap_and_group_issues()`, and lazy `parse_shacl_results_graph()`
- Built-in `.to_json()` and `.to_markdown()` renderers

## Server Health Models (`dartfx.utils.health`)

Provides harmonized server health, reachability, and fleet summary contracts shared by Data Artifex toolkits and `dartfx-fairproxy-api`:

- `ServerHealthReport`, `ProbeCheck`, `ServerHealthHistoryPoint`, `FleetHealthSummary`
- `derive_status_from_checks()` (reports `status="warn"` when TLS succeeds via AIA repair while keeping `healthy=True` and `availability="accessible"`)
- Extended fields including `country_code`, `availability`, `tls_status`, `blocking_provider`, `http_fallback_used`, and `next_check_at`

## Network & TLS Diagnostics (`dartfx.utils.network`)

- `dartfx.utils.network.tls`: `TlsStatus`, `classify_ssl_error()`, `get_ca_bundle_for_host()`, and `resolve_aia_intermediate_ca()`
- `dartfx.utils.network.diagnostics`: `AvailabilityState`, `HealthErrorCategory`, `ResponseDiagnosis`, `bypass_requests_cache()`, `classify_exception()`, `detect_waf_interstitial()`, `detect_parked_domain()`, `diagnose_http_response()`, and `classify_availability()`

## Safe XML Helpers (`dartfx.utils.xml`)

Provides a drop-in `ElementTree`-compatible facade (`from dartfx.utils import xml as ET`) shared across the Data Artifex ecosystem:

- All **parsing** functions (`parse`, `iterparse`, `fromstring`, `XML`, `ParseError`, `DefusedXMLParser`) are backed by `defusedxml.ElementTree` with explicit entity/external-reference blocking (`XMLSecurityError` alias for `DefusedXmlException`).
- Non-parsing tree construction, serialization, and typing utilities (`Element`, `SubElement`, `ElementTree`, `indent`, `register_namespace`, `tostring`, etc.) are re-exported from stdlib `xml.etree.ElementTree` in this single audited module.
- Includes `pretty_xml()` for non-mutating pretty-printing with an optional double-quoted XML declaration (removing any need for `xml.dom.minidom`), and `escape()` for pure-Python XML text escaping without importing `xml.sax`.

**Performance note**: `defusedxml.ElementTree` intentionally bypasses the C `_elementtree` accelerator to attach Expat safety handlers on the pure-Python `XMLParser`. Benchmarked on a 6.22 MB / 125,372-element DDI-Lifecycle XML file, this adds ~7–10 ms/MB (~1.8× on `iterparse`: 51 ms → 95 ms; ~2.5× on `parse`: 44 ms → 108 ms) while preserving low-memory streaming `iterparse`. RDF workloads (parsed via `rdflib`, e.g., DDI-CDI) are unaffected.

**Maintenance & Python 3.14+ note**: `defusedxml` (`0.7.1`) has had no upstream releases since 2021 and relies on `sys.modules` manipulation to load the pure-Python `xml.etree.ElementTree` module. It only uses `defusedxml.ElementTree` (not deprecated submodules like `cElementTree` or `lxml`) and has been verified with zero warnings through Python 3.15. Keeping all XML imports centralized behind `dartfx.utils.xml` allows swapping the parsing backend in a single file (e.g., to a stdlib Expat guard or `lxml`) if a future Python release breaks `defusedxml` or C-speed parsing becomes necessary.
