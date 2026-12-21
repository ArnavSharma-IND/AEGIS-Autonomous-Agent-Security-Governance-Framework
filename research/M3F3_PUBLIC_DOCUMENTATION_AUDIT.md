# AEGIS M3F.3 — Public Documentation Audit

**Date:** 2026-12-21

| Document | Accurate Description & Qualified Claims | Install / Offline Instructions | Local Paths (`0` expected) | Placeholders (`0` expected) | Status |
|---|---|---|---|---|---|
| `README.md` | Yes (`Controlled research prototype`, M3E.7 `B1 vs B2` non-significance disclosed) | `pip install -e ".[dev]"` & `python -m pytest -q` match `pyproject.toml` | `0` | `0` | **PASS** |
| `REPRODUCIBILITY.md` | Yes (notes GGUF BLAS/hardware nondeterminism & preserved `episodes.jsonl`) | Accurate (`AEGIS_OFFLINE_ONLY=1`, `--n-gpu-layers 0`, `M3E.6`/`M3E.7` commands) | `0` | `0` | **PASS** |
| `SECURITY.md` | Yes (links to `THREAT_MODEL.md` & `KNOWN_LIMITATIONS.md`) | N/A | `0` | `0` | **PASS** |
| `CONTRIBUTING.md` | Yes (notes license pending `LICENSE_REVIEW.md`, offline pytest rule) | Accurate (`python -m pytest -q`) | `0` | `0` | **PASS** |
| `CHANGELOG.md` | Yes (`0.1.0-rc1` M3A–M3F summary) | N/A | `0` | `0` | **PASS** |
| `CITATION.cff` | Yes (`version: 0.1.0`, `notes: License pending owner selection`) | N/A | `0` | `0` | **PASS** |
| `RELEASE_NOTES.md` | Yes (`v0.1.0-rc1 Draft`, pre-publication checklist) | N/A | `0` | `0` | **PASS** |
| `docs/architecture/` (`10` files) + `docs/FRAMEWORK_INTEGRATIONS.md` | Yes (security boundaries, threat model, and known limitations clearly visible) | N/A | `0` | `0` | **PASS** |

*Note:* `CITATION.cff` lists `given-names: Arnav`, `family-names: Sharma` as the software author metadata; all technical docs contain `0` local filesystem paths, `0` unsupported badges, and `0` broken relative links.
