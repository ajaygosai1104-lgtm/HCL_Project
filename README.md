# DNS & WHOIS Information Gathering Tool

A beginner-friendly OSINT web app that collects **public** DNS records and WHOIS registration data for a domain.
Built with Flask, dnspython, python-whois and plain HTML/CSS/JavaScript.

## Features
- Domain input with format validation and a loading animation
- DNS records: A, AAAA, MX, NS, TXT, CNAME, SOA
- WHOIS: domain, registrar, created / expires / updated dates, status, name servers, registrant organization
- Missing or privacy-protected data is shown as "Not available" and never made up
- Copy any result, export a full `.txt` report
- Responsive dark cybersecurity theme

## Project structure
```
dns-whois-tool/
├── app.py              # Flask backend + DNS/WHOIS logic
├── requirements.txt
├── templates/index.html
└── static/
    ├── style.css
    └── script.js       # fetch() calls and rendering
```

## Installation
Requires Python 3.9+ and an internet connection.
```bash
cd dns-whois-tool
python -m venv venv
# Windows:  venv\Scripts\activate
# Linux/Mac: source venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open **http://127.0.0.1:5000** and search a domain such as `example.com`.

## How it works
1. The browser sends `GET /api/lookup?domain=example.com` using the Fetch API.
2. Flask validates the domain, then queries DNS with `dnspython` and WHOIS with `python-whois`.
3. The JSON result is rendered as cards; the export button builds the TXT report in the browser.

## Security notes
- Passive only: ordinary DNS queries and WHOIS. No port scanning or probing of the target.
- Input is validated with a strict regex; IP addresses and single-label names are rejected.
- Results are inserted with `textContent`, preventing HTML injection.
- Simple rate limit (15 lookups per minute per IP) and the server binds to localhost with debug off.

## Troubleshooting
- *"DNS queries failed"*: check your internet connection or firewall (UDP/TCP port 53).
- *WHOIS errors*: some registries rate-limit or hide data; wait and retry.
- Use this tool only for education and authorised research.