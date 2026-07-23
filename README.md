# 🛰️ Failed Login Geo-Mapper

**A SOC-style threat intelligence console for SSH brute-force detection.**

Upload a raw SSH auth log and get failed-login parsing, GeoIP attribution,
threat scoring, brute-force detection, MITRE ATT&CK mapping, an interactive
world map, live charts, and downloadable PDF/CSV/HTML reports — all from a
single Flask app styled like a real security operations center.

**🔴 Live demo:** [Failed Login Geo Mapper](https://failed-login-geo-mapper.onrender.com/)

> Note: hosted on Render's free tier, so the first request after a period of
> inactivity may take 30–60 seconds to spin the server back up.

---

## Table of contents

- [Overview](#overview)
- [Features](#features)
- [Screen Recording](#screen-recording)
- [Tech stack](#tech-stack)
- [Architecture](#architecture)
- [Folder structure](#folder-structure)
- [Running locally](#running-locally)
- [Deployment](#deployment)
- [Backend integration notes](#backend-integration-notes)
- [Roadmap](#roadmap)
- [Author](#author)

---

## Overview

Failed Login Geo-Mapper turns a plain SSH `auth.log` file into an actionable
threat picture in seconds: who's trying to get in, where they're coming
from, how coordinated the attempts are, and which MITRE ATT&CK techniques
they map to — the kind of at-a-glance visibility a full SIEM gives an
enterprise SOC, without the licensing cost.

The analysis engine (`src/`) is a self-contained Python pipeline — parser,
GeoIP lookup, risk scoring, brute-force detector, MITRE mapper, chart/map
generation, and PDF reporting. `app.py` is a thin Flask layer that wires
those modules into a live web console: no detection or scoring logic lives
in the web layer.

---

## Features

| | |
|---|---|
| 🔍 **SSH Log Parsing** | Streams raw auth logs, extracts every failed-password event with timestamp, username, and source IP |
| 🌍 **GeoIP Attribution** | Resolves each attacker IP to country, city, and coordinates |
| 📊 **Threat Scoring** | Rolls up attempt volume into a LOW → CRITICAL threat level |
| 🛡️ **Brute-Force Detection** | Sliding time-window algorithm flags coordinated campaigns, not just totals |
| 🎯 **MITRE ATT&CK Mapping** | Classifies detected campaigns against T1110 Brute Force and sub-techniques |
| 🗺️ **Interactive World Map** | Every attacker plotted on a live, zoomable Folium map |
| 📈 **Live Charts** | Top attackers, country distribution, and severity breakdowns via Chart.js |
| 📄 **Report Exports** | One-click PDF incident report + CSV/HTML/TXT exports |
| 🖥️ **SOC-Style Dashboard** | Dark console UI with animated stat cards, built for an analyst's workflow |
| 📱 **Responsive** | Works on desktop, tablet, and mobile |

---

## Screen Recording


https://github.com/user-attachments/assets/4fe569ca-ab89-4e5d-a50c-8b6997ea29f8



---

## Tech stack

**Backend:** Python, Flask, gunicorn
**Analysis engine:** pandas, requests, folium, pycountry, matplotlib, reportlab
**Frontend:** Jinja2 templates, Tailwind CSS (CDN), Chart.js, vanilla JS
**Icons:** Lucide
**Hosting:** Render

---

## Architecture

```
 Upload            Parse & Enrich          Detect & Score            Visualize & Report
┌─────────┐       ┌────────────────┐      ┌──────────────────┐      ┌───────────────────┐
│ SSH log │──────▶│ parser.py       │────▶│ analyzer.py        │────▶│ visualization.py    │
│ (.txt / │       │ geo_lookup.py   │     │ bruteforce_        │     │ charts.py            │
│  .log)  │       │                 │     │   detector.py      │     │ dashboard.py         │
└─────────┘       └────────────────┘      │ mitre.py            │     │ pdf_report.py        │
                                           └──────────────────┘      └───────────────────┘
                                                                              │
                                                                              ▼
                                                                    Dashboard · Map · Charts
                                                                    Brute Force Table · MITRE
                                                                    PDF / CSV / HTML Reports
```

`app.py` calls these modules in that order for every analysis request and
writes all outputs to `output/`, exactly as the original CLI tool did — the
web UI is a new front end on the same artifacts.

---

## Folder structure

```
project/
├── app.py                    # Flask app — routes + orchestration only
├── Procfile                  # gunicorn start command (Render/Railway/etc.)
├── requirements.txt
├── README.md
├── src/                      # Analysis engine (unmodified)
│   ├── parser.py
│   ├── geo_lookup.py
│   ├── analyzer.py
│   ├── bruteforce_detector.py
│   ├── mitre.py
│   ├── visualization.py
│   ├── charts.py
│   ├── dashboard.py
│   └── pdf_report.py
├── static/
│   ├── css/style.css         # SOC dark theme (Tailwind + custom CSS vars)
│   ├── js/app.js             # Nav, animations, counters
│   └── images/
├── templates/                 # Flask/Jinja2 templates
│   ├── base.html
│   ├── index.html              # Landing page
│   ├── upload.html             # Drag & drop upload
│   ├── dashboard.html          # SOC dashboard
│   ├── map.html                 # Embedded Folium world map
│   ├── charts.html              # Chart.js visualizations
│   ├── bruteforce.html          # Searchable/sortable attack table
│   ├── mitre.html               # MITRE ATT&CK mapping
│   ├── reports.html             # Report downloads
│   └── about.html
├── uploads/                   # Uploaded log files land here
├── output/                    # Generated reports (CSV, PDF, HTML, PNG, JSON)
└── logs/                      # Sample logs (ssh_logs.txt, demo_logs.txt)
```

---

## Running locally

```bash
# 1. Create and activate a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Visit **http://localhost:5000**.

- Click **Analyze Logs** or go to **/upload**, then either drag in an SSH
  auth log (`.txt` / `.log`) or click **Use sample log data** to try it
  instantly with the bundled sample logs.
- GeoIP lookups call the free `ip-api.com` endpoint over HTTP, so an
  internet connection is required for public IPs to resolve to a
  country/city. Private IPs (RFC1918) are labeled "Private Network" and
  skipped on the map.

---

## Deployment

**Live instance:** deployed on [Render](https://render.com) at
[failed-login-geo-mapper.onrender.com](https://failed-login-geo-mapper.onrender.com/).

### Deploy your own on Render

1. Push this repo to GitHub (see below).
2. In Render: **New → Web Service**, connect the repo.
3. Settings:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app`
   - **Environment:** Python 3
4. Add an environment variable `SECRET_KEY` with a random value.
5. Deploy — Render builds and gives you a public URL.

> Render's free-tier filesystem is ephemeral — uploaded files and generated
> reports won't persist across deploys/restarts. Fine for a live demo where
> each visitor uploads and analyzes fresh.

### Railway / other buildpack platforms

The included `Procfile` (`web: gunicorn app:app`) is picked up
automatically — no extra config needed beyond `requirements.txt`.

### Vercel

Not a natural fit: this is a stateful Flask server (file uploads, reports
written to disk), which doesn't match Vercel's serverless model. If Vercel
is a requirement, deploy the Flask backend elsewhere (Render/Railway/Fly.io)
and put only a static frontend on Vercel that calls it as an API — a larger
restructuring than this project currently has.

### Pushing to GitHub

```bash
git init
git add .
git commit -m "Failed Login Geo-Mapper — SOC dashboard web app"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

`.gitignore` already excludes `venv/`, `__pycache__/`, and the contents of
`uploads/` and `output/`.

---

## Backend integration notes

`app.py` imports the existing modules directly and calls them in the same
sequence the original CLI tool used:

```
parser → geo_lookup → analyzer → bruteforce_detector → mitre
       → visualization / charts → dashboard → pdf_report
```

All CSV/TXT/HTML/PDF/PNG outputs are written to `output/` using the same
filenames the original tool produced, so the **Reports** page and the
standalone `dashboard.html` / `world_map.html` outputs work exactly as
before — the web UI is a new front end on the same artifacts, not a
reimplementation.

All file writes in `app.py` explicitly use `encoding="utf-8"`, since GeoIP
city/country names can contain non-Latin characters — without it, some
platforms (notably Windows, which defaults to `cp1252`) fail to write
reports for certain locations.

---

## Roadmap

- [ ] Persistent storage (S3 or a small database) so reports survive restarts on ephemeral hosts
- [ ] Multi-log-file history / comparison view
- [ ] Optional auth for the dashboard in multi-user deployments
- [ ] Live tail mode for streaming logs instead of one-shot upload

---

## Author

Built by Navya Syal as a portfolio project demonstrating end-to-end SSH threat analysis:
log parsing, GeoIP attribution, brute-force detection, MITRE ATT&CK mapping,
and SOC-style dashboard design — from raw log file to a deployed, working
security console.
