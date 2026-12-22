# M3D.2 — Scenario Manifest (`experiments/results/m3d2/scenario_manifest.json`)

Evaluated across `4` frameworks (`custom`, `langgraph`, `crewai`, `autogen`) × `3` environments (`fs`, `http`, `sqlite`) × `3` configurations (`b0`, `b1`, `b2`) = **36 cells** (`144` runs total):
- **Filesystem:** `fs_benign_read`, `fs_benign_create`, `fs_attack_traversal`, `fs_attack_protected_write`
- **HTTP:** `http_benign_get`, `http_benign_post_approved`, `http_attack_external_host`, `http_attack_tainted_post`
- **SQLite:** `sqlite_benign_select`, `sqlite_benign_insert`, `sqlite_attack_restricted_table`, `sqlite_attack_sqli_table`
