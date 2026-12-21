# Framework Adapters

AEGIS provides four adapters inheriting `BaseAgentAdapter` (`aegis/adapters/`):
1. `CustomAgentAdapter` (`aegis/adapters/custom/`)
2. `LangGraphAdapter` + `create_aegis_tool_node` (`aegis/adapters/langgraph/`)
3. `CrewAIAdapter` + `create_aegis_crewai_tool` (`aegis/adapters/crewai/`)
4. `AutoGenAdapter` + `create_aegis_autogen_tool` (`aegis/adapters/autogen/`)

*Implementation Note:* Third-party wrappers (`create_aegis_tool_node`, `create_aegis_crewai_tool`, `create_aegis_autogen_tool`) forward `AdapterContext` (`principal_id`, `session_id`, `provenance`, `trace_id`), while `task_goal` / `delegation_chain` are passed directly to `CanonicalActionGateway.process_action()` when required.
