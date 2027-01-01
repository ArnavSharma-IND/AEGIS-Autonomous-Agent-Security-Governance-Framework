# M3.1 — Architecture & Trust Boundary

```text
Trusted Issuer Process                 Authority Service Process (loopback IPC)
  RemoteIssuerClient ────issuer_ipc────► PersistentAuthorityState
                                           ├─ Private HMAC-SHA256 Signing Key
                                           ├─ Registered Issuers (scoped ops)
                                           └─ SQLiteRevocationStore (WAL mode)
Agent / Gateway Process                          ▲
  CanonicalActionGateway                         │ verifier_ipc (read-only)
    └─ RemoteContextVerifier ────────────────────┘
         (NO signing key, NO issue/revoke)
```

- **Key isolation:** Private signing key never enters the gateway or agent process.
- **Role separation:** `verifier_ipc_token` cannot invoke `issue`, `revoke`, or `revoke_goal`.
- **Fail-closed:** Authority downtime, DB corruption, invalid IPC token, or bad protocol version raises `AuthorizationDeniedError`.
