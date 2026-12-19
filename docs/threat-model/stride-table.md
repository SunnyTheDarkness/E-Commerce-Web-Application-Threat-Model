# STRIDE analysis

| Threat | Attack | Component / data flow | Spoofing | Tampering | Repudiation | Info disclosure | Denial of service | Elevation of privilege | Controls |
|---|---|---|---|---|---|---|---|---|---|
| T01 SQL injection | A01 search, A02 login | 3.0 Catalog Search, 1.0 Auth / SQLite | A02: log in as another user | Query altered, data modified | | A01: users and password hashes read | | A02: admin access without the password | C01 parameterised queries, C06 validation, C07 read-only DB access |
| T02 Stored XSS | A04 reviews | 4.0 Reviews Engine / rendered HTML | Script acts as the victim | Page content altered | | A07: session cookie readable by script | | | C02 output escaping and CSP, C06 sanitise on write, HttpOnly cookie |
| T03 OS command injection and path traversal | A06 invoice download | 6.0 PDF Invoice Engine / OS shell / file store | | Files altered | | Files outside invoices/ readable | Long-running or crashing commands | Commands run with the app's OS rights | C03 `shell=False`, filename allow-list, path sandbox |
| T04 IDOR | A05 order details | 5.0 Order History / orders table | | | No record of who viewed what | Other customers' orders and addresses exposed | | Horizontal privilege escalation | C04 ownership check, UUID ids, audit log |
| T05 CSRF | A03 account update | 2.0 Account Service / users table | Request forged as the logged-in victim | Email and shipping address changed | Victim cannot prove they did not make the change | | | | C05 CSRF token, SameSite cookie, Origin check |
**Note on A07:** A07 (session cookie issued without HttpOnly, SameSite or Secure) is
not counted as a separate attack. It is a contributing weakness that increases the
impact of T02 (stored XSS) by letting injected script read the session token.