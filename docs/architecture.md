# Architecture

## Components

```mermaid
flowchart LR
    C[Claude<br/>MCP client] -- HTTPS --> A[Apache<br/>TLS, Let's Encrypt]
    O((Mailbox owner<br/>browser/phone)) -- HTTPS --> A
    A -- "HTTP 127.0.0.1:8765" --> S[vmmcp-server<br/>user vmmcp, sandboxed]
    S -- "IMAP 127.0.0.1:143<br/>mailbox*vmmcp" --> D[Dovecot]
    S -- "SMTP 127.0.0.1:25" --> P[Postfix]
    S --- DB[(SQLite<br/>state.db)]
    S --- L[/audit.log/]
    F[Fail2ban] -. reads .-> L
    W[Webmin module] -- vmmcp-admin --json --> DB
```

- **Apache** terminates TLS and forwards only the connector paths.
- **vmmcp-server** is a single Python process (MCP Python SDK + Starlette +
  Uvicorn). It is both the OAuth authorization server and the MCP resource
  server.
- **Dovecot** is reached with a master user that only works from localhost.
- **Postfix** sends mail from the mailbox's own address; DKIM signing and all
  outgoing checks apply as for any other mail.
- **Webmin module** and **`vmmcp-admin`** manage which mailboxes are enabled.

## Connecting (OAuth)

```mermaid
sequenceDiagram
    participant C as Claude
    participant S as vmmcp-server
    participant O as Owner (browser)
    C->>S: POST /register (redirect_uri must be allowlisted)
    C->>O: open /authorize?...&code_challenge=...
    O->>S: GET /authorize
    S-->>O: 302 /login?req=...
    O->>S: POST /login (address, MCP password, TOTP)
    S-->>O: 302 https://claude.ai/api/mcp/auth_callback?code=...&state=...
    O->>C: code
    C->>S: POST /token (code + PKCE verifier)
    S-->>C: access token (1 h) + refresh token
    loop every hour
        C->>S: POST /token (refresh token)
        S-->>C: new pair, old refresh token is dead
    end
```

## Sending with confirmation

```mermaid
sequenceDiagram
    participant C as Claude
    participant S as vmmcp-server
    participant O as Owner
    C->>S: create_draft(...)
    C->>S: request_send(draft_uid)
    S-->>C: confirm_url (valid 30 min)
    C->>O: "Please confirm: <link>"
    O->>S: GET /confirm/<token>  (sees recipients and full text)
    O->>S: POST /confirm/<token> + TOTP code
    S->>S: draft unchanged? code fresh? not sent yet?
    S->>Postfix: deliver
    S->>Dovecot: copy to Sent, remove draft
```

## Data stored

| What | Where | Form |
|---|---|---|
| MCP password | `state.db` | scrypt hash |
| TOTP secret | `state.db` | clear (needed to verify codes); file is `0600` |
| Access/refresh tokens | `state.db` | SHA-256 hash |
| Dovecot master password | `/etc/virtualmin-mail-mcp/master.secret` | clear, `0640 root:vmmcp` |
| Mail | Dovecot | never copied or cached by the service |
| Audit log | `/var/log/virtualmin-mail-mcp/audit.log` | no subjects, bodies or correspondents |
