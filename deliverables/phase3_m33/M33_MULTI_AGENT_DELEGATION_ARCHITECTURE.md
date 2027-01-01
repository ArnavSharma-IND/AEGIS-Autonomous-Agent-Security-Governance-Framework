# M3.3 Multi-Agent Delegation Architecture

Implemented via `DelegationEdge` and `DelegationGraph` in `aegis/evaluation/m33/delegation.py`.

## Graph Properties
- **Explicit DAG:** Tracks `parent_agent -> child_agent` edges indexed by `edge_id` and `child_agent`.
- **Cycle prevention:** `_creates_cycle(parent, child)` rejects self-loops and multi-hop cycles before inserting an edge.
- **Strict scope attenuation:** Child `allowed_operations`, `allowed_tools`, and `allowed_recipients` must be subsets of its parent's active edge scope (or root scope).
- **Transitive revocation propagation:** `revoke_agent_subtree(agent_id)` marks the agent and every descendant revoked, revokes every bound edge, and returns all descendant `context_id`s so `DynamicGoalAuthorizationEngine` revokes them directly in `TrustedAuthorizationAuthority`.
- **No delegation from revoked parents:** `add_delegation()` fails closed if `parent_agent` is revoked.
