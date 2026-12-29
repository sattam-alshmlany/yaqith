# Yaqith (يقظ): uptime and security monitor

Yaqith checks websites every few minutes. It notices when one goes down, when a security certificate is about to expire, when a port opens that should be closed, and which known vulnerabilities the software behind a port may have. It sends an alert, and shows everything on one public page.

The dashboard has a page for the overview, the services (and one for each), security, vulnerabilities and incidents. Every page has its own key figures and charts.

**Live page:** https://sattam-alshmlany.github.io/yaqith/

It watches my other project, [Wasl](https://github.com/sattam-alshmlany/arabic-support-desk), and the services Wasl depends on. So when Wasl breaks, I can see in one look whether the problem is mine or somewhere below it.

## What it checks

| Check | How often | Alert |
|---|---|---|
| Is the site up, and how fast does it answer | Every round | When it goes down, and when it is back |
| Certificate: valid, issuer, days left, TLS version | Every round | At 14 days left |
| Six headers that protect visitors, such as HSTS and CSP | Every round | Shown on the page |
| 14 ports attackers try first, such as SSH, databases and Remote Desktop | Once a day | When an unexpected one opens |
| The software and version behind each open port, compared with the global list of known vulnerabilities (CVE) | Once a day | When a critical one, or one used in real attacks, is new on my own server |

## Scan a machine at home

```bash
python -m yaqith --scan 192.168.1.10
```

It prints the open ports, the software behind them and the possible vulnerabilities, and saves nothing. It needs [Nmap](https://nmap.org). It refuses public addresses that are not listed in `targets.toml`.

## How it works

```mermaid
flowchart LR
    T[Every 5 minutes] --> A[GitHub Actions<br>Python checks]
    A --> D[(PostgreSQL<br>90 days of history)]
    A --> M[Email or Telegram]
    A --> P[GitHub Pages<br>status page]
```

Each round is one database transaction: all of it is saved, or none of it.

## Decisions worth explaining

- **No false alarms.** A service is down only after three failures in a row, seconds apart. If every service fails at once, the monitor itself is offline, so nothing is recorded.
- **No repeated alarms.** One alert at the start of an outage and one at the end. A unique index in the database makes a second open outage for the same service impossible.
- **No lost alarms.** An alert is saved before it is sent. If sending fails, it goes out with the next round.
- **It tests itself.** One target has a certificate that expired on purpose. The page shows whether Yaqith still catches it.
- **Its login can do little harm.** The database account sees only Yaqith's own tables. A test proves it cannot read anything else.
- **No good news by accident.** If Nmap or the vulnerability database does not answer, the last result stays, with its date. An empty answer is never shown as "safe", and a host that stays silent is never shown as "closed".
- **Less noise.** Some old entries blame every version of a product. Those are left out, so what remains names a version or a range.
- **It looks, it does not attack.** It reads what a server announces about itself. It never tries to use a vulnerability.
- **It scans only where allowed.** The scan runs against a practice lab, two old web servers that the workflow starts on its own machine, and `scanme.nmap.org`, which the Nmap project keeps open for light scanning.
- **Up means working.** Some hosts answer with a page of their own while the app behind it is asleep. For my own app Yaqith also asks the app itself.
- **Tested against the outside world.** The [Live test](.github/workflows/live.yml) workflow checks public test sites with broken certificates, and compares every number with curl, OpenSSL, Nmap and the CVE database.

## Limits

- A vulnerability match is possible, not proven. Linux distributions often fix a hole and keep the old version number.
- Since April 2026 NVD does not score every new entry. Those are shown as "not scored".
- GitHub can start a scheduled round late. The page shows the real time of the last check and says so when it is old. `database/on_time.sql` makes PostgreSQL start the rounds instead.
- The length of an outage is approximate, because it is measured between two checks.
- Response times are measured from GitHub's servers, not from Saudi Arabia.
- GitHub pauses schedules in a repository with no changes for 60 days.

## Run it

```bash
pip install -r requirements.txt
python -m yaqith --site _site
python -m http.server -d _site
```

Without `DATABASE_URL` it uses a local SQLite file. To choose what it watches, edit `targets.toml`.

To put it online:

1. Run `database/setup.sql` on PostgreSQL and set a password for `yaqith_writer`.
2. In the repository settings, set Pages to "GitHub Actions".
3. Add these as Actions secrets. Only the first two are needed.

| Secret | What it is |
|---|---|
| `DATABASE_URL` | Address of the database for `yaqith_writer`, without the password |
| `DATABASE_PASSWORD` | The password of `yaqith_writer` |
| `SMTP_USER`, `SMTP_PASSWORD` | A Gmail address and its app password, for alerts by email |
| `ALERT_EMAIL` | Who gets the emails, if not the same address |
| `NVD_API_KEY` | Optional, for faster answers from NVD |
| `TELEGRAM_TOKEN`, `TELEGRAM_CHAT` | For alerts on Telegram |

## Tests

```bash
pip install pytest ruff
pytest
```

They cover the checks, the outage rules and the alerts. On GitHub every database test runs on both SQLite and PostgreSQL. `python tests/sample.py FOLDER` builds the page with made-up data, to work on the design.

## Built with

Python (asyncio, httpx, cryptography), Nmap, PostgreSQL, GitHub Actions, and plain HTML, CSS and JavaScript. Built with the help of AI tools.

This product uses the NVD API but is not endorsed or certified by the NVD.
