# Failed Login Geo-Mapper

A SOC-style web console for SSH brute-force detection: upload an auth log,
and get failed-login parsing, GeoIP attribution, threat scoring, brute-force
detection, MITRE ATT&CK mapping, an interactive world map, charts, and
downloadable PDF/CSV reports — all from a single Flask app.

The original analysis engine (`src/*.py`) is untouched. This project only
adds a Flask web layer and a dark, dashboard-style UI on top of it.

---

## Folder structure

```
project/
├── app.py                  # Flask app — routes + orchestration only
├── requirements.txt
├── README.md
├── src/                    # Original analysis engine (unmodified)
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
│   ├── css/style.css       # SOC dark theme (Tailwind + custom CSS vars)
│   ├── js/app.js           # Nav, animations, counters
│   └── images/
├── templates/               # Flask/Jinja2 templates
│   ├── base.html
│   ├── index.html            # Landing page
│   ├── upload.html           # Drag & drop upload
│   ├── dashboard.html        # SOC dashboard
│   ├── map.html               # Embedded Folium world map
│   ├── charts.html            # Chart.js visualizations
│   ├── bruteforce.html        # Searchable/sortable attack table
│   ├── mitre.html             # MITRE ATT&CK mapping
│   ├── reports.html           # Report downloads
│   └── about.html
├── uploads/                 # Uploaded log files land here
├── output/                  # Generated reports (CSV, PDF, HTML, PNG, JSON)
└── logs/                    # Sample logs (ssh_logs.txt, demo_logs.txt)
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
- GeoIP lookups call the free `ip-api.com` endpoint over HTTPS/HTTP, so an
  internet connection is required for public IPs to resolve to a country/city.
  Private IPs (RFC1918) are labeled "Private Network" and skipped on the map.

---

## Notes on the backend integration

`app.py` imports the existing modules directly (`from parser import ...`,
etc.) and calls them in the same sequence the original CLI tool did:

```
parser → geo_lookup → analyzer → bruteforce_detector → mitre
       → visualization / charts → dashboard → pdf_report
```

All CSV/TXT/HTML/PDF/PNG outputs are written to `output/` using the same
filenames the original tool produced, so the **Reports** page and the
standalone `dashboard.html` / `world_map.html` outputs continue to work
exactly as before — the web UI is a new front end on the same artifacts.

---

## Deployment

### Render

1. Push this project to a GitHub repository (see below).
2. In Render, create a **New Web Service** from that repo.
3. Settings:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app`
   - **Environment:** Python 3
4. Add an environment variable `SECRET_KEY` with a random value.
5. Deploy — Render will build and expose a public URL.

> Render's filesystem is ephemeral on the free tier — uploaded files and
> generated reports won't persist across deploys/restarts, which is fine
> for a demo tool but worth knowing.

### Vercel

This app is a stateful Flask server (file uploads, generated reports on
disk), which doesn't fit Vercel's serverless model well. If you still want
Vercel involved:
- Deploy the Flask backend on **Render** (or Railway/Fly.io) as above.
- On Vercel, deploy only a static frontend that calls the Render API — this
  would require splitting the Jinja templates into a separate static/SPA
  frontend, which is a larger restructuring than this project currently has.
- For a single deploy target, Render (or any host that runs a persistent
  Python process) is the simpler fit for this app as built.

### GitHub

```bash
cd project
git init
git add .
git commit -m "Failed Login Geo-Mapper — SOC dashboard web app"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

Add a `.gitignore` (see below) so uploads/output aren't committed:

```
venv/
__pycache__/
*.pyc
uploads/*
!uploads/.gitkeep
output/*
!output/.gitkeep
```

---

## Tech stack

- **Backend:** Python, Flask
- **Analysis engine:** pandas, requests, folium, pycountry, matplotlib, reportlab (all pre-existing)
- **Frontend:** Flask/Jinja2 templates, Tailwind CSS (CDN), Chart.js, vanilla JS
- **Icons:** Lucide

## Author

Built as a portfolio project demonstrating end-to-end SSH threat analysis:
log parsing, GeoIP attribution, brute-force detection, MITRE ATT&CK mapping,
and SOC-style dashboard design.
