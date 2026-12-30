# M3.4 Framework Integration Audit

| Framework | Installed Version | Real Adapter Class | Normalization Pathway | Policy Engine |
|---|---|---|---|---|
| `custom` | `aegis-builtin` | Canonical `ActionEnvelope` | Direct | M3.3 `DynamicGoalAuthorizationEngine` + `TrustedAuthorizationAuthority` |
| `langgraph` | `1.0.8` (`langchain-core 1.2.12`) | `aegis.adapters.langgraph.adapter.LangGraphAdapter` | `ToolCall` dict -> `ActionEnvelope` | Same real AEGIS engine |
| `crewai` | `1.15.52` | `aegis.adapters.crewai.adapter.CrewAIAdapter` | `tool_input` dict -> `ActionEnvelope` | Same real AEGIS engine |
| `autogen` | `0.7.5` (`autogen-agentchat`) | `aegis.adapters.autogen.adapter.AutoGenAdapter` | JSON string `arguments` -> `ActionEnvelope` | Same real AEGIS engine |

No framework-specific policy copies exist. No fallback bypasses exist.
