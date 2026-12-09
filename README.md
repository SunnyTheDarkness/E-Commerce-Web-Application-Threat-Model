# E-Commerce-Web-Application-Threat-Model
Python (Flask) e-commerce security prototype demonstrating Union-Based SQLi, Stored XSS, OS Command Injection, IDOR, and CSRF alongside STRIDE threat modeling and Defense-in-Depth mitigations.
# E-Commerce Web Application Security Prototype: STRIDE & Defense-in-Depth

> **Educational Disclaimer:** This application intentionally contains vulnerable endpoints (`/vulnerable/*`) created strictly for local academic demonstration and security testing. Do **not** deploy this application to a public-facing server.

## Overview

This repository contains a Python-based E-commerce web application built with **Flask** and **SQLite** to model, exploit, and mitigate five critical web application vulnerabilities. Each scenario compares an insecure implementation against a hardened **Defense-in-Depth** implementation mapped to a **STRIDE** threat model created in **OWASP Threat Dragon**.

### Covered Attack Scenarios

| # | Attack Scenario | Target Endpoint | STRIDE Categories | Layered Python Defenses (Defense-in-Depth) |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Union-Based SQL Injection** | Product Search & Login | Tampering, Information Disclosure | Parameterized queries (`?` placeholders), strict input type/length validation, least-privilege DB operations |
| **2** | **Stored Cross-Site Scripting (XSS)** | Customer Product Reviews | Spoofing, Tampering | Jinja2 contextual auto-escaping, HTML sanitization (`bleach`), `HttpOnly` & `SameSite` session cookies, Content Security Policy (CSP) headers |
| **3** | **OS Command Injection** | PDF Invoice Generator | Tampering, Elevation of Privilege | Eliminating shell invocation (`subprocess.run(..., shell=False)`), strict alphanumeric/UUID filename allowlisting, canonical path checks |
| **4** | **Insecure Direct Object Reference (IDOR)** | Order History Lookup | Information Disclosure, Elevation of Privilege | Server-side session ownership verification (`order.user_id == current_user.id`), non-sequential UUID order identifiers |
| **5** | **Cross-Site Request Forgery (CSRF)** | Account Email & Shipping Address Update | Spoofing, Tampering | Per-session cryptographic anti-CSRF tokens, `SameSite=Strict` cookies, `Origin`/`Referer` header validation |

---

## Repository Structure

```text
ecommerce-security-project/
├── threat-model/
│   ├── ecommerce-dfd.json       # OWASP Threat Dragon Data Flow Diagram & STRIDE model
│   └── ecommerce-dfd.png        # Exported DFD diagram showing trust boundaries
├── app/
│   ├── app.py                   # Main Flask application (/vulnerable vs. /secure routes)
│   ├── database.py              # SQLite initialization and seed data (users, products, orders)
│   ├── templates/               # Jinja2 HTML templates (storefront, reviews, orders, profile)
│   └── invoices/                # Local storage directory for generated PDF invoices
├── exploits/
│   └── demo_payloads.md         # Proof-of-concept payloads and curl/browser test steps
├── requirements.txt             # Python dependencies (Flask, fpdf2, bleach, etc.)
└── README.md                    # Project documentation and setup guide
```

---

## Getting Started

### Prerequisites
* Python 3.10+
* `pip` and `venv`

### Installation & Local Execution

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/ecommerce-security-project.git
   cd ecommerce-security-project
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # macOS / Linux:
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Initialize the database and run the Flask server:**
   ```bash
   python app/database.py
   python app/app.py
   ```

5. **Access the application:**
   Open `http://127.0.0.1:5000` in your browser. Use the navigation bar toggle (or `/vulnerable` and `/secure` route prefixes) to test each exploit payload and verify the corresponding Defense-in-Depth controls.

---

## Threat Modeling

The system architecture and trust boundaries are documented in `threat-model/ecommerce-dfd.json` and can be viewed or edited using **OWASP Threat Dragon**:
* **Trust Boundary 1 (Client–Server):** Separates the untrusted customer/attacker browser from the Python Flask application.
* **Trust Boundary 2 (Application–Data/OS):** Separates the Flask application logic from the SQLite database and local PDF filesystem utilities.

---

## Author
* **Phan Phúc Chánh** (`s4134508`) — Bachelor of Information Technology, RMIT University Vietnam****
