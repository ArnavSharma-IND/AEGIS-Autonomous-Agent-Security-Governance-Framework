# M3.4 Known Limitations

1. **Adapter normalization vs live LLM agent loops:** Evaluation invokes real `LangGraphAdapter`, `CrewAIAdapter`, and `AutoGenAdapter` normalization over framework-native tool-call payloads paired with the real AEGIS engine; it does not run live LLM-driven multi-turn graph/crew/chat loops.
2. **Race-initial attempt excluded from parity denominator:** `M33-S15` attempt `#0` is a nondeterministic thread race and is retained in raw logs but excluded from the deterministic parity denominator (`27` comparable attempts).
3. **Simulated execution boundary:** Inherits M3.3's documented simulated commit boundary (real OS/Docker containment verified in M3.2).
4. **Statistical hypothesis testing deferred to M3.5.**
