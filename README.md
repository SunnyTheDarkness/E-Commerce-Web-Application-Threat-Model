# E-Commerce Web Application Threat Model

A small Flask storefront used to teach web application security. It includes a deliberately vulnerable build and a hardened build with the same shop features, so you can compare behavior side by side. Run it only on your local machine: the vulnerable build contains working security flaws by design.

## What is included

| Build | Address | Purpose |
| --- | --- | --- |
| Vulnerable | <http://127.0.0.1:5001> | Shows the unsafe behavior for the demo attacks. |
| Hardened | <http://127.0.0.1:5002> | Applies the controls described below. |
| CSRF attacker page | <http://127.0.0.1:5003> | Optional separate-origin form demo. |

Both storefronts share the same SQLite database and shop UI. They use separate session cookie names, so sign in to each build separately. The local demo accounts are `alice` / `alice-demo-pw`, `bob` / `bob-demo-pw`, and `admin` / `admin-demo-pw`.

## Security scenarios

| Scenario | Vulnerable behavior | Hardened behavior |
| --- | --- | --- |
| SQL injection in catalog search and login | User input is joined into SQL text. Search can expose database fields and login can be bypassed. | Validated inputs, parameterized SQL, and read-only database connections for reads. |
| Stored cross-site scripting in product reviews | Review text is rendered as trusted HTML. | Review sanitization, template escaping, a Content Security Policy, and hardened session cookies. |
| Invoice command injection and path traversal | An untrusted filename is passed through a shell command and can resolve outside the invoice folder. | Shell-free tool invocation, filename/path validation, an invoice-folder boundary, and ownership checks. |
| Insecure direct object reference in orders | Sequential order IDs can be used to view another customer's order and contact details. | Opaque UUID references and server-side ownership checks. |
| Cross-site request forgery on account updates | A logged-in browser can submit an account update without a token or origin check. | Same-origin validation, a per-session CSRF token, and a `SameSite=Strict` cookie. |

The vulnerable login also issues a cookie without `HttpOnly`, `SameSite`, or `Secure`. This is shown as a contributing weakness to the stored XSS scenario rather than as a separate attack. On local HTTP, the hardened cookie's `Secure` flag is off unless `COOKIE_SECURE=1` is set for an HTTPS deployment.

See [the STRIDE table](docs/threat-model/stride-table.md) for impact categories and control IDs.

## Setup

Use Python 3 and install the dependencies from the repository root:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On macOS or Linux, activate the environment with `source .venv/bin/activate` instead.

Initialize or reset the demo data and generate sample invoices:

```powershell
python -m app.common.seed
```

**This command clears and recreates the local demo database.** It removes existing demo accounts, orders, and sessions before seeding fresh records.

## Run the storefronts

Start each build in a separate terminal from the repository root:

```powershell
python -m app.vulnerable.app
```

```powershell
python -m app.hardened.app
```

Open `http://127.0.0.1:5001` and `http://127.0.0.1:5002`. The storefront includes product search, reviews, account updates, orders, and invoice downloads.

If GNU Make is installed, run `make help` to see shortcuts. `make vulnerable`, `make hardened`, and `make attacker` each start one server and should run in separate terminals.

To run the real browser-based CSRF demo, open a third terminal and serve the attacker page:

```powershell
python -m http.server 5003 --bind 127.0.0.1 --directory demo/csrf_attacker
```

Follow [the attacker page guide](demo/csrf_attacker/README.md). Sign in to Alice's account on each shop first, then open the page with `?target=5001` or `?target=5002` and click **Claim your prize**. The hardened rejection is recorded in `data/audit.log`.

## Tests

Run the tests with:

```powershell
python -m pytest -v
```

Or run the suites individually:

```powershell
python -m pytest tests/test_vulnerable.py -v
python -m pytest tests/test_hardened.py -v
python -m pytest tests/test_regression.py -v
```

The vulnerable suite demonstrates that each flaw is present, the hardened suite checks its mitigations, and the regression suite checks legitimate shop behavior. **The test fixtures also reseed the shared demo database**, so stop both servers and expect local demo data and sessions to be reset when running tests.

## Project map

- `app/common/`: shared database, sessions, templates, assets, and demo data seeding.
- `app/vulnerable/`: intentionally unsafe routes, served on port 5001.
- `app/hardened/`: mitigated routes, security controls, and audit logging, served on port 5002.
- `demo/csrf_attacker/`: static attacker-origin page for the account-update CSRF exercise.
- `docs/threat-model/`: STRIDE analysis and threat model diagrams.
- `tests/`: vulnerable behavior, mitigations, and normal-use regression checks.
- `data/`: local SQLite database, invoice PDFs, and hardened-build audit log; generated data is ignored by Git.

This is a teaching application, not a production storefront. Do not expose the vulnerable server to a network or use real credentials or personal information.
