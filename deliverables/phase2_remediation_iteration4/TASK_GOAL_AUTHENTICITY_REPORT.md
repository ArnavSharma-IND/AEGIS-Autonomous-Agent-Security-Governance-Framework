# Task-Goal Authenticity Report

- `TrustedAuthorizationContext` is signed over deterministic canonical JSON (`canonical_payload()`) using HMAC-SHA256 with a private authority key (`secrets.token_bytes(32)` by default; zero hardcoded secrets).
- Verification uses constant-time `hmac.compare_digest`.
- Any tampered field (`allowed_recipients`, `execution_capabilities`, `expires_at`, etc.), caller-forged signature, or missing authority on the gateway raises `AuthorizationDeniedError`.
- Verified in `TestTrustedAuthorizationAuthenticity` (`tests/integration/test_phase2_iteration4_authority.py`).
