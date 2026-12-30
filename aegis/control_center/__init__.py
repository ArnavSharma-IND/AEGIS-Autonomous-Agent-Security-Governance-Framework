"""AEGIS Control Center read-only FastAPI application package."""

from aegis.control_center.app import create_control_center_app

__all__ = ["create_control_center_app"]
