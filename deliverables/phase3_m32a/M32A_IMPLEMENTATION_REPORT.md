# AEGIS M3.2a — Implementation Report

**Base Commit:** `6413aca462dc51e8c9d17e3e0b0da5957b9bf2c8` (`phase2/security-remediation`)  
**Changed Source File:** `aegis/execution/offline_guard.py`

## Root Cause & Exact Fix
- **Before:** `_guarded_connect(sock_self: socket.socket, address: Any) -> Any` failed `mypy` at line 96 (`[assignment]`) because typeshed types `socket.socket.connect` as `Callable[[_socket.socket, tuple[Any, ...] | str | Buffer], None]` (`socket.socket` is narrower than `_socket.socket`, and return type was `Any` instead of `None`).
- **After:** Imported `_socket` under `if TYPE_CHECKING:` and changed signature to `_guarded_connect(sock_self: _socket.socket, address: object) -> None:`, calling `OfflineExecutionGuard._orig_connect(sock_self, address)` and returning `None`.
- **No `Any` added, no new `type: ignore` added, zero runtime behavior change.**
