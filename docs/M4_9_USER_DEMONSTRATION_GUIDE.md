# AEGIS M4.9 — Final User Demonstration Workflow

This guide walks through one complete end-to-end local demonstration of the AEGIS Control Center (`aegis/control_center/`).

> **Data Provenance Distinction:**
> - **Controlled Demonstration Records:** Safe synthetic scenarios generated locally by `aegis/control_center/demo_runner.py` or File Inspection operations.
> - **Historical Research Data:** Frozen M3A–M3E.7 benchmark records under `experiments/results/` (displayed separately in Analytics).
> - **Production Activity:** AEGIS is a research prototype; no live production traffic is claimed.

---

## 12-Step Demonstration Walkthrough

1. **Start AEGIS locally:**
   ```bash
   python -m aegis.control_center.app
   ```
   Confirm Uvicorn binds to `http://127.0.0.1:8765`.
2. **Inspect system health:**
   Open `http://127.0.0.1:8765/` (or query `GET /api/health`) and verify `status: ok`.
3. **Review agent inventory:**
   Select **Agent Inventory** in the right-hand navigation rail (backed by `GET /api/agents`) to inspect registered agent principals and roles.
4. **Inspect action history:**
   Select **Action History** (`GET /api/actions`) to review normalized `ActionEnvelope` decisions (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`).
5. **Review framework integrations:**
   Select **Framework Integrations** (`GET /api/frameworks`) to inspect `CustomAgentAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, and `AutoGenAdapter` status.
6. **Explore security events:**
   Select **Security Events** (`GET /api/events`) to inspect gateway stage records and evidence trails.
7. **Upload the M4.5 TXT fixture:**
   Open **File Inspection**, select `AEGIS_M4.5_Upload_Inspection_Test.txt` via **Browse Files** or drag-and-drop (`POST /api/files/upload`), and verify its SHA-256 hash and sanitized filename.
8. **Run the ten supported inspection scenarios (`T-01`–`T-10`):**
   Switch to **A. INSPECT** (`POST /api/files/{file_id}/inspect`) to view prompt-injection/credential findings (redacted), then switch to **B. TEST** (`POST /api/files/{file_id}/test`) to execute `T-01` through `T-10`.
9. **Inspect an authorized gateway operation:**
   Switch to **C. OPERATIONS** (`POST /api/files/{file_id}/operations`):
   - Run `read_uploaded_summary` (`ALLOW`, `verified: true`).
   - Run `write_inspection_report` with `approve_operation=false` (`REQUIRE_APPROVAL`), then with `approve_operation=true` (`ALLOW`).
   - Run `delete_sandbox_file` (`DENY`).
10. **Review interactive Analytics:**
    Select **Security Analytics** (`GET /api/analytics`) to compare **Live Operational Analytics**, **Controlled Demonstration Analytics**, and **Historical Research Analytics** with interactive filters (`time_range`, `framework`, `decision`, `risk_level`).
11. **Export an inspection report:**
    Click **Export TXT** or **Export JSON** (`GET /api/files/{file_id}/report?format=txt|json`) and confirm synthetic credentials remain redacted.
12. **Inspect the resulting evidence trail:**
    Return to **Security Events** (`GET /api/events` or `GET /api/evidence`) to verify that the File Inspection and Operation executions appended new immutable evidence records.
