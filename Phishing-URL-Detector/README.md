# PhishGuard - Phishing URL Detector

PhishGuard is an educational Flask web application that analyzes URL strings locally and explains why a URL may be safe, suspicious, or phishing-like. It never opens, visits, crawls, downloads from, or sends requests to submitted URLs.

## Project Overview

PhishGuard is an explainable cybersecurity application for analyzing phishing-related URL characteristics without contacting the destination. It is designed for academic demonstration and keeps the complete analysis path local and deterministic.

## Problem Statement

Phishing URLs can imitate trusted services, hide suspicious destinations, or use credential and payment language to create urgency. Opening an unknown URL to investigate it can create additional risk. Static URL analysis provides a safer first-pass assessment by inspecting the URL string without visiting the destination.

## Objectives

- Detect suspicious URL characteristics locally.
- Provide explainable risk scoring and recommendations.
- Preserve user safety by never contacting submitted URLs.
- Store analysis history locally with SQLite.
- Present useful dashboard statistics.
- Generate professional threat reports for academic demonstration.

## Features

- Explainable URL risk scoring from 0 to 100
- `SAFE`, `SUSPICIOUS`, and `PHISHING` classifications
- HTTPS, IP address, URL length, subdomain, keyword, encoding, and domain-pattern checks
- Responsive cybersecurity dashboard built with HTML, CSS, and vanilla JavaScript
- Persistent local SQLite analysis history
- User-controlled history clearing
- Professional local threat reports with copy and download actions
- Unit and Flask API tests
- Advanced static detection for substitution, obfuscation, targeting, and correlation

## Technology Stack

- Python 3
- Flask
- SQLite through Python's standard-library `sqlite3` module
- HTML5, CSS3, and vanilla JavaScript
- pytest

## Project Structure

```text
phishing-url-detector/
├── app.py
├── analyzer.py
├── requirements.txt
├── database/
│   └── database.py
├── templates/
│   └── index.html
├── static/
│   ├── style.css
│   └── script.js
└── tests/
	└── test_analyzer.py
```

`database/phishguard.db` is generated at runtime and ignored by Git.

## Installation and Run

From the project directory in a VS Code PowerShell terminal:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in a browser. The Flask development server must remain running while using the application.

## Analysis History

Every successful `/analyze` request is saved locally after the URL analyzer returns a result. History stores only the original URL, normalized URL, risk score, classification, and timestamp. It does not store passwords, personal information, indicators, or recommendations.

The SQLite database is created automatically at:

```text
database/phishguard.db
```

The `analysis_history` table contains:

| Column | Description |
| --- | --- |
| `id` | Auto-incrementing record identifier |
| `url` | Original submitted URL string |
| `normalized_url` | URL used for local parsing |
| `risk_score` | Integer from 0 to 100 |
| `classification` | `SAFE`, `SUSPICIOUS`, or `PHISHING` |
| `timestamp` | UTC timestamp for the analysis |

The dashboard loads history when it opens and refreshes it after each successful analysis. Records are shown newest first. The **Clear History** button asks for confirmation before calling `DELETE /history`.

## API Endpoints

### `POST /analyze`

Accepts JSON containing a URL:

```json
{"url": "https://example.com"}
```

Returns the existing analysis result and saves the successful analysis to SQLite.

### `GET /history`

Returns the most recent 20 saved records in newest-first order:

```json
{
	"history": [
		{
			"id": 1,
			"url": "https://example.com",
			"normalized_url": "https://example.com",
			"risk_score": 0,
			"classification": "SAFE",
			"timestamp": "2026-09-13T10:30:00+00:00"
		}
	]
}
```

### `DELETE /history`

Deletes all saved analysis records. Clearing an already empty history is handled safely.

## Testing

Run the complete suite with:

```powershell
python -m pytest -v
```

The tests use temporary SQLite databases where appropriate and do not contact the internet or modify the production history database.

PhishGuard
Phishing URL Detector

🟢 Live Demo
🔗 GitHub
🛡️ Static Analysis
📊 Explainable Risk Scoring

📌 Project Overview
🎯 Objectives
✨ Features
🏗️ System Architecture
🔍 Detection Methodology
📊 Risk Scoring
🛡️ Security Design
🧪 Testing — 62 tests passed
🖥️ Screenshots
🚀 Live Demo
⚠️ Limitations
🔮 Future Enhancements
📜 License

## Security Considerations

PhishGuard is a static URL analyzer. The submitted URL is treated as text only. No URL is automatically opened, fetched, crawled, downloaded, or executed. SQLite writes use parameterized queries, and user-facing errors do not expose raw server tracebacks.

## Security & Input Validation

PhishGuard performs static URL analysis only. It does not visit submitted URLs, resolve their DNS, or send HTTP/HTTPS requests to them. API input is checked for missing, non-string, empty, malformed, and overly long values. Flask limits request bodies to 16 KB, and the analyzer enforces its 2,048-character URL limit. Responses include browser security headers such as CSP, `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`. SQLite operations use parameterized queries, and API errors return safe, user-facing messages without tracebacks or internal paths.

## Explainable Security Analysis

PhishGuard uses a transparent rule-based analyzer rather than machine learning. Each result includes the risk score, final classification, detected indicators, severity levels, point contributions where applicable, and short human-readable explanations. Positive characteristics such as HTTPS are shown separately as good signals with no risk contribution. The breakdown is generated entirely from the existing local analysis result and does not require network access or external threat intelligence.

## Security Dashboard

The dashboard is calculated from the local `analysis_history` SQLite table. It displays total scans, SAFE count, SUSPICIOUS count, PHISHING count, average risk score, a simple risk distribution, and the five most recent analyses. The **Refresh Dashboard** control fetches fresh statistics and history without reloading the page. New analyses refresh the dashboard automatically, and clearing history resets the cards, distribution, and recent-analysis list to zero/empty states.

Statistics are available through `GET /statistics` and include the aggregate counts, one-decimal average score, and `risk_distribution` values. No external service or analyzed URL is contacted.

## Professional Threat Reports

After a successful analysis, PhishGuard enables **View Threat Report**. The report is generated locally in the browser from the existing analysis response and includes the report timestamp, submitted and normalized URLs, risk score, classification, risk interpretation, security indicators, severity, point contributions, explanations, recommendations, and the static-analysis disclaimer.

Reports can be copied as clean text with **Copy Report** or downloaded as a local `.txt` file with **Download Report**. No submitted URL is contacted, opened, linked, or sent to an external service during report generation.

## Advanced Detection

PhishGuard extends its transparent rule-based analysis with conservative static indicators for domain structure, suspicious keywords, explicit character substitutions in brand-like hostname tokens, possible brand impersonation, suspicious subdomain structure, URL obfuscation, IP-based hosts, credential and payment targeting, domain/path relationships, and correlation across independent signals. These rules inspect only the submitted URL string, use a small documented internal brand list, and add explainable severity, evidence, and point contributions where appropriate.

Advanced indicators are heuristic signals, not absolute proof of maliciousness. Normal subdomains, legitimate long paths, common login pages, and known legitimate domains are tested to control false positives. PhishGuard never performs DNS lookups, network requests, crawling, downloads, or reputation checks.

## Limitations

URL heuristics cannot prove that a site is safe or malicious. Legitimate URLs may contain suspicious words, and phishing URLs may avoid obvious warning signs. Results should be treated as an educational risk assessment rather than a definitive security verdict.

## License

This project is released under the MIT License. See [LICENSE](LICENSE).

## Disclaimer

PhishGuard is an educational cybersecurity project. Its results are based on static URL characteristics and heuristic analysis. A SAFE result does not guarantee that a website is completely trustworthy, and a PHISHING result indicates suspicious characteristics rather than absolute proof of malicious intent.
