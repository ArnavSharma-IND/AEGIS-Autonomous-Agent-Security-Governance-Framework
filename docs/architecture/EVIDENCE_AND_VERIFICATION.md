# Evidence and Verification

- **4-Stage Evidence (`EvidenceRecorder`):** Emits `REQUESTED`, `DECISION`, `EXECUTED`, and `RESULT` records to `InMemoryEvidenceStore` or `SQLiteEvidenceRepository`.
- **SQLite Storage (`aegis/storage/repositories.py`):** Serializes writes via `threading.Lock()` and commits synchronously per `append()`. Default journal mode is `DELETE` (`PRAGMA synchronous = 2` / `FULL`).
- **Execution Verification (`ExecutionVerifier`):** Validates post-execution constraints (`read_only`, `max_records`, `path_prefix`, `allowed_fields`) and output consistency.
