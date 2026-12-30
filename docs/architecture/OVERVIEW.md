# AEGIS Architecture Overview

AEGIS is a framework-independent runtime security and governance layer positioned between autonomous AI agent frameworks (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`) and tool execution environments (`LocalFilesystem`, `LocalHTTP`, `SQLite`).

```mermaid
flowchart LR
    FW["Agent Framework (Custom / LangGraph / CrewAI / AutoGen)"] --> AD["BaseAgentAdapter + ActionNormalizer"]
    AD --> GW["CanonicalActionGateway"]
    GW --> DP["ActionDispatcher"]
    DP --> REG["Sealed ToolRegistry"]
    REG --> WRK["SubprocessToolWorker (HMAC-SHA256)"]
    WRK --> VER["ExecutionVerifier"]
    GW --> EV["EvidenceRecorder (InMemory / SQLite)"]
```
