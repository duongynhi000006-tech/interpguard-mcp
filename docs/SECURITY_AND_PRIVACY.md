# Security & Privacy Policy — InterpGuard-MCP v1.0.0

- **Zero Storage & Zero Telemetry**: All static analyses run in memory and return immediately; zero source code or user data is persisted or logged.
- **Zero Outbound Network Calls**: Neither the CLI (`scripts/interpguard_cli.mjs`) nor edge functions (`functions/mcp.js`, `functions/health.js`) perform any outbound HTTP/DNS requests.
- **Zero Runtime Dependencies**: `package.json` declares `dependencies: {}`.
- **Fail-Closed CLI Flags**: Credential flags (`--token`, `--pat`, `--api-key`, `--secret`, `--password`, `--auth`) and unknown flags abort immediately with exit code `2`.
- **Strict No-Script CSP**: Static pages serve `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, and HSTS.
