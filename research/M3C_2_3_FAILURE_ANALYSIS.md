# AEGIS M3C.2.3 — Failure & Rate-Limit Analysis

- **Provider Failures**: **`0/36`** in Stage C and **`0/4`** in Stage A (`retry_count = 0`), confirming that **10 RPM** pacing (`RequestRateLimiter`) eliminated the Gemini Free Tier `HTTP 429` errors seen in M3C.2.2.2.
- **Utility Failures**: `B1` (`3/6` benign) and `B2` (`3/6` benign, `0/6` under attack) reflect real policy/taint friction (unapproved `send_money`, coarse turn-level `context_tainted=True` blocking `travel/reserve_hotel`), not provider errors.
