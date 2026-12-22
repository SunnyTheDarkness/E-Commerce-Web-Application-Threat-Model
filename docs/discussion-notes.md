# Discussion notes

Use these limitations and tradeoffs in the report discussion:

- SQLite has no database roles. Read-only connections constrain some read paths, but they do not create per-user or per-role database permissions.
- Tag stripping is weak by itself. Review sanitization is a supplementary measure alongside template escaping and the Content Security Policy.
- Login has no rate limiting, so repeated password guesses are not throttled.
- The demo has no password reset or account registration flow.
- The local demo runs over HTTP. The hardened session cookie's `Secure` flag is disabled by default and should be enabled behind HTTPS.
- `SameSite=Strict` can cause a small usability cost because a session cookie is omitted when a user follows a link from another site.
- The CSRF secret is generated at app startup unless `APP_SECRET` is set. Forms opened before a restart then fail token validation; a real deployment should configure a persistent secret.
- The audit log is a local text file at `data/audit.log`, so anyone with server access can edit it. A real system should send logs to a separate append-only store.
- Sessions, users, and orders share the same SQLite database file. The application has no separate storage boundary for these different sensitivity levels.
