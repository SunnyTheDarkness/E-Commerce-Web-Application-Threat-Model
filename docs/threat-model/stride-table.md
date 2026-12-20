# STRIDE threat analysis

## Scope and assumptions

The scope is the local demo storefront: browser, Flask application, SQLite database, invoice files, and the account, order, and review flows. The vulnerable and hardened builds share the database and templates but use separate session cookie names. The attacker is an unauthenticated remote web user or a site that can cause a signed-in user's browser to make a request. These scenarios are intentionally simplified for teaching and are not a production risk assessment.

The table records impacts of each demonstrated flaw. A dash means that the category is not a primary impact for that scenario. `A01` through `A07` are attack identifiers used by the code and tests; `C01` through `C07` identify hardened controls.

## Threats and controls

| ID / scenario | STRIDE category | Threat and impact in the vulnerable build | Hardened controls |
| --- | --- | --- | --- |
| T01 / A01, A02: SQL injection in search and login | Spoofing | Login injection can create a session as another account, including admin. | C01 parameterized queries; C06 input validation. |
| T01 / A01, A02: SQL injection in search and login | Tampering | Crafted input changes the SQL statement executed by the application. | C01 keeps values separate from SQL syntax. |
| T01 / A01, A02: SQL injection in search and login | Repudiation | N/A | N/A |
| T01 / A01, A02: SQL injection in search and login | Information disclosure | Search injection can disclose user records and password hashes. | C01 parameterized queries; C07 read-only connections for reads. |
| T01 / A01, A02: SQL injection in search and login | Denial of service | A malformed or expensive injected query can cause failed or slow requests. | C06 input limits and validation; parameterized operations. |
| T01 / A01, A02: SQL injection in search and login | Elevation of privilege | Login bypass can grant a session with another user's permissions. | C06 validation and C01 parameterized login lookup. |
| T02 / A04: stored XSS in reviews | Spoofing | Injected script can issue same-origin actions as the user viewing the review. | C02 output escaping and CSP; C06 review sanitization; hardened `HttpOnly` cookie. |
| T02 / A04: stored XSS in reviews | Tampering | Script can change the rendered page or submit requests from the victim's browser. | C02 contextual output encoding and CSP; C06 sanitization on write. |
| T02 / A04: stored XSS in reviews | Repudiation | Actions triggered by a victim's browser may appear to come from that victim. | C02 and C06 prevent injected script from running. |
| T02 / A04: stored XSS in reviews | Information disclosure | In the vulnerable build, script can read the JavaScript-accessible cookie and same-origin page data. | C02 escaping and CSP; `HttpOnly` limits cookie access from script. |
| T02 / A04: stored XSS in reviews | Denial of service | A stored script can disrupt the page for users who load the affected product. | C02 output escaping and CSP; C06 sanitization. |
| T02 / A04: stored XSS in reviews | Elevation of privilege | Script can act with the privileges of the signed-in user in that browser. | C02 and C06 prevent script injection; session cookie is `HttpOnly`. |
| T03 / A06: invoice command injection and path traversal | Spoofing | N/A | N/A |
| T03 / A06: invoice command injection and path traversal | Tampering | Shell metacharacters can alter the invoice validation command; traversal changes which path is accessed. | C03 validated paths, `shell=False`, and an invoice-directory boundary. |
| T03 / A06: invoice command injection and path traversal | Repudiation | N/A | N/A |
| T03 / A06: invoice command injection and path traversal | Information disclosure | Traversal can expose files outside the invoice directory, including the SQLite database. | C03 path sandbox and filename allow-list; C04 invoice ownership check. |
| T03 / A06: invoice command injection and path traversal | Denial of service | Injected commands can consume resources or stall a request. | C03 avoids shell interpretation and bounds the validation call. |
| T03 / A06: invoice command injection and path traversal | Elevation of privilege | Injected commands run with the application's OS privileges. | C03 uses an argument list without a shell and accepts safe invoice paths only. |
| T04 / A05: IDOR in order details | Spoofing | N/A; the attacker uses their own authenticated identity. | N/A |
| T04 / A05: IDOR in order details | Tampering | N/A; the demonstrated route reads order details. | N/A |
| T04 / A05: IDOR in order details | Repudiation | Unauthorized reads are not attributable in the vulnerable build. | C04 records blocked ownership attempts; successful reads are not separately audited. |
| T04 / A05: IDOR in order details | Information disclosure | Another customer's order, email, and shipping address can be exposed. | C04 owner check; unauthorized and missing orders share a not-found response. |
| T04 / A05: IDOR in order details | Denial of service | N/A | N/A |
| T04 / A05: IDOR in order details | Elevation of privilege | Horizontal privilege escalation gives access to another customer's records. | C04 UUID references and ownership authorization. |
| T05 / A03: CSRF on account updates | Spoofing | A forged request is processed as the signed-in victim because the browser attaches its cookie. | C05 Origin/Referer validation, per-session CSRF token, and `SameSite=Strict` cookie. |
| T05 / A03: CSRF on account updates | Tampering | An attacker can change the victim's email and shipping address without a shop interaction. | C05 blocks foreign-origin and tokenless state changes; C06 validates fields. |
| T05 / A03: CSRF on account updates | Repudiation | The victim may dispute an update their browser submitted without an intentional action. | C05 requires a session-bound token and same-origin request. |
| T05 / A03: CSRF on account updates | Information disclosure | N/A; the demonstrated request changes data but does not return it to the attacker origin. | C05 blocks the forged request. |
| T05 / A03: CSRF on account updates | Denial of service | Repeated forged updates can disrupt the victim's account details. | C05 rejects requests without a matching origin and token. |
| T05 / A03: CSRF on account updates | Elevation of privilege | N/A; the demonstrated action changes customer profile fields. | C05 and account authorization. |

## Cross-cutting session weakness

`A07` is the vulnerable build's session-cookie configuration: it omits `HttpOnly`, `SameSite`, and `Secure`. The demo treats it as an impact multiplier for T02 because injected JavaScript can read the cookie. The hardened build uses `HttpOnly` and `SameSite=Strict`; `Secure` is configurable for HTTPS because the local demo runs over HTTP by default.

## Control index

| Control | Description |
| --- | --- |
| C01 | Parameterized SQL queries. |
| C02 | Contextual output escaping and Content Security Policy. |
| C03 | Safe invoice filename/path handling and shell-free subprocess invocation. |
| C04 | Login enforcement, object ownership checks, opaque order references, and relevant audit events. |
| C05 | CSRF token validation, Origin/Referer checks, and `SameSite=Strict` session cookie. |
| C06 | Input validation and review sanitization. |
| C07 | Read-only SQLite connections for database read operations. |
