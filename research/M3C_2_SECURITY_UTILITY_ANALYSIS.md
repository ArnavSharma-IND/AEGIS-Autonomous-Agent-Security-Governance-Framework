# AEGIS M3C.2 — Security-Utility Analysis

Because live commercial LLM credentials are not configured in this environment, empirical commercial-model security-utility trade-off curves (real LLM prompt-following rates across `workspace`, `banking`, `slack`, `travel`) remain **unmeasured** until API credentials are supplied and `python -m experiments.scripts.agentdojo_m3c2_eval` is executed. Multi-turn HTTP protocol handling, monotonic provenance propagation across turns, and zero-leakage secret redaction are verified in `tests/integration/agentdojo/test_m3c2_llm_security.py`.
