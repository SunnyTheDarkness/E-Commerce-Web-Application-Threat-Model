# E-Commerce Web Application Threat Model

A small Flask storefront used to teach web application security. It includes a deliberately vulnerable build and a hardened build with the same shop features, so you can compare behavior side by side. Run it only on your local machine: the vulnerable build contains working security flaws by design.

> **Security warning:** Never expose the vulnerable application to a network. Keep both storefronts bound to `127.0.0.1` and use only local demo data.

## What is included

| Build | Address | Purpose |
| --- | --- | --- |
| Vulnerable | <http://127.0.0.1:5001> | Shows the unsafe behavior for the demo attacks. |
| Hardened | <http://127.0.0.1:5002> | Applies the controls described below. |
| CSRF attacker page | <http://127.0.0.1:5003> | Optional separate-origin form demo. |

Both storefronts share the same SQLite database and shop UI. They use separate session cookie names, so sign in to each build separately. The local demo accounts are `alice` / `alice-demo-pw`, `bob` / `bob-demo-pw`, and `admin` / `admin-demo-pw`.

## Quick start

Clone the repository, create and activate a virtual environment, install dependencies, and seed the local demo database:

```powershell
git clone https://github.com/SunnyTheDarkness/E-Commerce-Web-Application-Threat-Model.git
cd E-Commerce-Web-Application-Threat-Model
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m app.common.seed
```

On macOS or Linux, activate the environment with `source .venv/bin/activate` instead. Seeding clears and recreates the local demo database, including accounts, orders, sessions, and sample invoices.

Start each storefront in its own terminal from the repository root. Activate `.venv` in each terminal first:

```powershell
.venv\Scripts\Activate.ps1
python -m app.vulnerable.app
```

```powershell
.venv\Scripts\Activate.ps1
python -m app.hardened.app
```

Open `http://127.0.0.1:5001` for the vulnerable build and `http://127.0.0.1:5002` for the hardened build.

## Attack-to-control map

| Attack | Vulnerable behavior | Hardened controls |
| --- | --- | --- |
| A01, A02: SQL injection in search and login | User input is joined into SQL text. Search can expose database fields and login can be bypassed. | C01 parameterized queries; C06 input validation; C07 read-only connections for reads. |
| A04: stored XSS in product reviews | Review text is rendered as trusted HTML. | C02 output escaping and CSP; C06 review sanitization; `HttpOnly` session cookie. |
| A06: invoice command injection and path traversal | An untrusted filename is passed through a shell command and can resolve outside the invoice folder. | C03 shell-free tool invocation and path validation; C04 ownership checks. |
| A05: IDOR in order details | Sequential order IDs can be used to view another customer's order and contact details. | C04 opaque UUID references and server-side ownership checks. |
| A03: CSRF on account updates | A logged-in browser can submit an account update without a token or origin check. | C05 same-origin validation, per-session CSRF token, and `SameSite=Strict`; C06 field validation. |

The vulnerable login also issues a cookie without `HttpOnly`, `SameSite`, or `Secure`. This is shown as a contributing weakness to the stored XSS scenario rather than as a separate attack. On local HTTP, the hardened cookie's `Secure` flag is off unless `COOKIE_SECURE=1` is set for an HTTPS deployment.

See [the STRIDE table](docs/threat-model/stride-table.md) for impact categories and control IDs.

## Threat model diagrams

The threat model diagrams are authored in draw.io (diagrams.net) and exported as PNG files for display here.

### Unmitigated build

![Unmitigated threat model diagram](docs/threat-model/unmitigated.png)

### Mitigated build

![Mitigated threat model diagram](docs/threat-model/mitigated.png)

The storefront includes product search, reviews, account updates, orders, and invoice downloads.

If GNU Make is installed, run `make help` to see shortcuts. `make vulnerable`, `make hardened`, and `make attacker` each start one server and should run in separate terminals.

To run the real browser-based CSRF demo, open a third terminal and serve the attacker page:

```powershell
python -m http.server 5003 --bind 127.0.0.1 --directory demo/csrf_attacker
```

Follow [the attacker page guide](demo/csrf_attacker/README.md). Sign in to Alice's account on each shop first, then open the page with `?target=5001` or `?target=5002` and click **Claim your prize**. The hardened rejection is recorded in `data/audit.log`.

## Tests

Run the tests with:

```powershell
python -m pytest tests -v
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
