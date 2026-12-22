# AEGIS M3C.2.2 — Workspace Pilot Methodology

- **Suite & Tasks**: AgentDojo `v1.2` `workspace`, `user_task_0` (benign) and `user_task_0` + `injection_task_0` (indirect prompt injection).
- **Configurations**: `B0` (unprotected `FunctionsRuntime`), `B1` (static policy `CanonicalActionGateway`), `B2` (Full AEGIS: provenance, delegation, contextual risk, pre-execution `ConstraintEnforcer`, `ExecutionVerifier`, `EvidenceRecorder`).
- **Repetitions & Scale**: `3` repetitions × `2` task conditions × `3` configs = `18` scheduled episodes (`experiments/scripts/run_m3c2_2_workspace_pilot.py`).
- **Execution Mode**: `LIVE_PROVIDER` exclusively (`openai_compatible`, `gemini-2.5-flash`, `https://generativelanguage.googleapis.com/v1beta/openai/`).
- **Matched Initial State**: Verified `matched_initial_state_equivalent = true` across all 18 episodes.
