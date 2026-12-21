# Contributing to AEGIS

Contributions are welcome under the [MIT License](LICENSE).

## Development Guidelines
1. Keep all tests offline-capable (`AEGIS_OFFLINE_ONLY=1`); never add live external API calls to default `pytest`.
2. Preserve historical experimental records under `experiments/results/`.
3. Ensure new security controls include regression tests under `tests/`.
4. Run `python -m pytest -q` before submitting changes.
