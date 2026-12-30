# AEGIS M3F — Research Positioning and Novelty Analysis

## 1. Research Problem & Gap
Autonomous AI agents invoke external tools across heterogeneous frameworks (`LangGraph`, `CrewAI`, `AutoGen`, custom loops). Existing defenses frequently rely on prompt-level guardrails, framework-specific callbacks, or coarse static allowlists that (a) do not generalize across frameworks, (b) lose provenance across multi-step tool outputs and encodings, (c) fail to enforce monotonic delegation attenuation, or (d) lack atomic single-use approval binding and independent side-effect verification.

## 2. Conservative Contribution Statement
Individual mechanisms in AEGIS—capability/policy evaluation, taint tracking, delegation chains, HMAC subprocess authentication, and append-only audit logging—are established security primitives. **AEGIS's contribution lies in their unified, framework-independent runtime composition**:
1. **Canonical Action Governance:** Normalizing heterogeneous framework tool calls into a single `ActionEnvelope` evaluated by `CanonicalActionGateway` before any side effect occurs.
2. **Integrated Multi-Signal Enforcement:** Combining principal authentication, argument-level transformation-aware provenance (`Base64`/URL/JSON), monotonic delegation attenuation, goal-aware alignment, advisory contextual risk, and `canonical_hash()`-bound single-use human approvals.
3. **Authenticated Subprocess Execution & Independent Verification:** Enforcing per-launch HMAC-SHA256 worker authorization and post-execution state verification separated from model reasoning.
4. **Reproducible CPU-Local Cross-Framework Evaluation & Independent Audit:** Demonstrating end-to-end enforcement across `4` frameworks with `Qwen2.5-1.5B-Instruct-Q4_K_M` (`528` total episodes in M3E.4+M3E.5), paired with independent raw-data recomputation and mutation testing (M3E.7).

## 3. Claims Requiring Manual Literature Verification
Detailed bibliographic comparisons against external papers (e.g., AgentDojo upstream publication, CaMeL, FIDES, Progent, SecTool) are marked `[REFERENCE VERIFICATION REQUIRED]` in `research/AEGIS_RESEARCH_PAPER.md` rather than citing unverified DOIs or venues from memory.
