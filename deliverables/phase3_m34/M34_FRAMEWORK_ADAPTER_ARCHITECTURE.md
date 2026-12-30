# M3.4 Framework Adapter Architecture

Implemented in `aegis/evaluation/m34/adapters.py`:
- Instantiates real `LangGraphAdapter(gw)`, `CrewAIAdapter(gw)`, and `AutoGenAdapter(gw)` backed by a real `CanonicalActionGateway`.
- Each framework translates its native tool-call shape (`name`/`args`, `tool_name`/`tool_input`, JSON-encoded `arguments`) into a canonical `ActionEnvelope`.
- Verifies identity (`agent_id`), tool name (`tool_name`), and operation (`operation`) preservation before recording outcomes.
- All authorization decisions flow exclusively through the real AEGIS engine.
