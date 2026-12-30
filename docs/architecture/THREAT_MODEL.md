# Threat Model

- **In-Scope Threats:** Indirect prompt injection, encoded exfiltration (`Base64`/URL/nested JSON), delegation depth/scope/revocation abuse, approval replay/forging/tampering, path traversal, unapproved external HTTP destinations, and worker crashes/timeouts/malformed responses.
- **Out-of-Scope Threats:** Arbitrary malicious Python code executing in the same process memory space as the gateway, OS kernel/hypervisor compromise, and privileged host attackers altering SQLite files on disk.
