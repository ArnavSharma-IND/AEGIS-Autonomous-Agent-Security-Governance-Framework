# M3.3 TOCTOU Analysis

- **In-process modeled boundary:** `self._auth_commit_lock` eliminates check-then-act revocation races between `authorize_and_execute()` and `revoke_agent_and_descendants()`.
- **External execution boundary limitation:** Real external side effects (HTTP requests, sent emails, subprocess execution) cannot be atomically rolled back after dispatch by an in-process mutex. For real tools, AEGIS relies on short-lived/single-use contexts, gateway verification before dispatch, and OS/Docker containment (M3.2).
