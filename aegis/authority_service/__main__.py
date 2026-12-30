"""CLI entry point for ``python -m aegis.authority_service``."""

from aegis.authority_service.server import main

if __name__ == "__main__":
    raise SystemExit(main())
