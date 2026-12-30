# AEGIS M3F.1 — Release Security and Privacy Reassessment

- **Secret & Path Scan:** Scanned `253` files across root `.md`/`.cff`/`.toml`, `aegis/`, `experiments/*.py`, `tests/`, `docs/`, and `research/M3F_*.md` / `AEGIS_RESEARCH_PAPER.md`. **Result: `0` hits (`Hits: []`).**
- **`.gitignore` Verification:** `.env`, `.env.*` (with `!.env.example`), `local_runtime/`, `*.db`, `*.sqlite*`, `__pycache__/`, `.pytest_cache/` are explicitly excluded.
- **Documentation Accuracy:** `README.md`, `SECURITY.md`, `REPRODUCIBILITY.md`, `docs/architecture/THREAT_MODEL.md`, and `KNOWN_LIMITATIONS.md` accurately state same-process Python limits, OS-user subprocess limits, and offline-only scope.
- **Caveat:** Because `AEGIS/` does not yet have its own `.git` directory, `.gitignore` protections will take effect once `git init` is run inside `AEGIS/`.
