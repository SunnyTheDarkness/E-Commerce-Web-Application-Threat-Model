# Local CSRF demo

1. From the repository root, start the vulnerable shop with `python -m app.vulnerable.app`.
2. In a second terminal, start the hardened shop with `python -m app.hardened.app`.
3. In a third terminal, serve this page with `python -m http.server 5003 --bind 127.0.0.1 --directory demo/csrf_attacker`.
4. Sign in as `alice` (`alice-demo-pw`) on `http://127.0.0.1:5001/login` and separately on `http://127.0.0.1:5002/login` so each app has an active session.
5. Visit `http://127.0.0.1:5003/?target=5001` and click **Claim your prize** to see the vulnerable account update; then visit `http://127.0.0.1:5003/?target=5002` and click it again to see **Request blocked.** Check `data/audit.log` for the hardened `csrf_blocked` entry.
