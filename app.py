"""
Failed Login Geo-Mapper — Flask Web Application
==================================================

This app is a thin orchestration layer over the existing, unmodified
cybersecurity backend located in `src/`. No detection, scoring, or
parsing logic lives here — this file only wires the existing modules
together, manages uploads, and serves the SOC-style dashboard UI.

Existing modules reused as-is:
    parser.py, geo_lookup.py, analyzer.py, bruteforce_detector.py,
    mitre.py, visualization.py, charts.py, dashboard.py, pdf_report.py
"""

import os
import sys
import json
import csv
import time
import uuid
from datetime import datetime

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, jsonify, send_from_directory, send_file, abort
)
from werkzeug.utils import secure_filename

# ---------------------------------------------------------------------------
# Make the existing backend importable (unmodified — just added to path)
# ---------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
SRC_DIR = os.path.join(BASE_DIR, "src")
sys.path.insert(0, SRC_DIR)

from parser import extract_failed_ips, extract_failed_events          # noqa: E402
from geo_lookup import lookup_ip                                       # noqa: E402
from analyzer import (                                                 # noqa: E402
    count_ips, count_countries, suspicious_ips, calculate_risk
)
from bruteforce_detector import detect_bruteforce                      # noqa: E402
from mitre import map_attack                                           # noqa: E402
from visualization import generate_map                                 # noqa: E402
from charts import generate_top_attackers_chart, generate_country_chart  # noqa: E402
from dashboard import generate_dashboard                               # noqa: E402
from pdf_report import generate_pdf                                    # noqa: E402

# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
OUTPUT_FOLDER = os.path.join(BASE_DIR, "output")
SAMPLE_LOG_FOLDER = os.path.join(BASE_DIR, "logs")
ALLOWED_EXTENSIONS = {"txt", "log"}

for folder in (UPLOAD_FOLDER, OUTPUT_FOLDER, SAMPLE_LOG_FOLDER):
    os.makedirs(folder, exist_ok=True)

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-failed-login-geo-mapper")

# In-memory store for the most recent analysis (single-operator demo tool).
# Persisted to disk as JSON so a page refresh / server restart survives.
LATEST_ANALYSIS_PATH = os.path.join(OUTPUT_FOLDER, "latest_analysis.json")
LATEST_ANALYSIS = None

REPORT_FILES = {
    "pdf": ("security_report.pdf", "application/pdf"),
    "failed_ips_csv": ("failed_ips.csv", "text/csv"),
    "country_csv": ("country_summary.csv", "text/csv"),
    "suspicious_csv": ("suspicious_ips.csv", "text/csv"),
    "bruteforce_csv": ("bruteforce_report.csv", "text/csv"),
    "mitre_csv": ("mitre_mapping.csv", "text/csv"),
    "summary_txt": ("attack_summary.txt", "text/plain"),
    "dashboard_html": ("dashboard.html", "text/html"),
    "world_map_html": ("world_map.html", "text/html"),
}

MITRE_DESCRIPTIONS = {
    "T1110": "Adversaries attempt many passwords against one or more accounts "
             "to gain access when the correct password is unknown.",
    "T1110.001": "A specific brute-force variant where a small set of common "
                 "or guessable passwords is tried against known usernames.",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def load_latest_analysis():
    """Load the last analysis from disk into memory on startup."""
    global LATEST_ANALYSIS
    if LATEST_ANALYSIS is None and os.path.exists(LATEST_ANALYSIS_PATH):
        try:
            with open(LATEST_ANALYSIS_PATH, "r", encoding="utf-8") as f:
                LATEST_ANALYSIS = json.load(f)
        except Exception:
            LATEST_ANALYSIS = None
    return LATEST_ANALYSIS


def run_analysis(file_paths, source_labels):
    """
    Run the FULL existing analysis pipeline (unmodified backend modules)
    against one or more uploaded log files, then persist all reports into
    output/ exactly as the original CLI tool (main.py) did.
    """
    global LATEST_ANALYSIS

    ips, events = [], []
    for path in file_paths:
        ips += extract_failed_ips(path)
        events += extract_failed_events(path)

    if not ips:
        raise ValueError(
            "No failed login attempts were found in the uploaded file(s). "
            "Make sure this is an SSH auth log containing 'Failed password' lines."
        )

    # --- Geo lookups (existing geo_lookup.py, unmodified) ------------------
    # A local cache avoids repeat lookups for the same IP within one run.
    geo_cache = {}
    results = []
    for ip in ips:
        if ip not in geo_cache:
            geo_cache[ip] = lookup_ip(ip)
        results.append(geo_cache[ip])

    # --- Analysis (existing analyzer.py, unmodified) ------------------------
    ip_summary = count_ips(results)
    country_summary = count_countries(results)
    high_risk = suspicious_ips(ip_summary)
    risk = calculate_risk(ip_summary)

    # --- Brute force + MITRE (existing modules, unmodified) -----------------
    bruteforce_attacks = detect_bruteforce(events, threshold=5, window_minutes=5)
    mitre_data = []
    for attack in bruteforce_attacks:
        mapping = map_attack(attack)
        mitre_data.append({
            "ip": attack["ip"],
            "technique": mapping["technique"],
            "id": mapping["id"],
            "tactic": mapping["tactic"],
        })

    # --- Write CSV / TXT reports (same output contract as original main.py) -
    # NOTE: encoding="utf-8" is required on every write here — GeoIP city/
    # country names can contain non-Latin characters (e.g. Vietnamese,
    # Cyrillic, CJK). Without it, Python falls back to the platform's
    # default encoding, which on Windows is cp1252 ("charmap") and cannot
    # represent those characters, causing a UnicodeEncodeError at write time.
    with open(os.path.join(OUTPUT_FOLDER, "failed_ips.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["IP Address", "Country", "City", "Latitude", "Longitude"])
        for item in results:
            w.writerow([item["ip"], item["country"], item["city"], item["lat"], item["lon"]])

    with open(os.path.join(OUTPUT_FOLDER, "country_summary.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Country", "Attempts"])
        for country, count in sorted(country_summary.items(), key=lambda x: x[1], reverse=True):
            w.writerow([country, count])

    with open(os.path.join(OUTPUT_FOLDER, "suspicious_ips.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["IP Address", "Attempts"])
        for ip, count in sorted(high_risk.items(), key=lambda x: x[1], reverse=True):
            w.writerow([ip, count])

    with open(os.path.join(OUTPUT_FOLDER, "bruteforce_report.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["IP Address", "Attempts", "Start Time", "End Time", "Severity"])
        for attack in bruteforce_attacks:
            w.writerow([attack["ip"], attack["attempts"], attack["start"], attack["end"], attack["severity"]])

    with open(os.path.join(OUTPUT_FOLDER, "mitre_mapping.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["IP Address", "MITRE Technique", "Technique ID", "Tactic"])
        for attack in bruteforce_attacks:
            m = map_attack(attack)
            w.writerow([attack["ip"], m["technique"], m["id"], m["tactic"]])

    with open(os.path.join(OUTPUT_FOLDER, "attack_summary.txt"), "w", encoding="utf-8") as f:
        f.write("FAILED LOGIN GEO-MAPPER REPORT\n")
        f.write("=" * 50 + "\n\n")
        f.write(f"Total Failed Attempts : {len(results)}\n")
        f.write(f"Unique Attacker IPs   : {len(ip_summary)}\n")
        f.write(f"Countries Detected    : {len(country_summary)}\n")
        f.write(f"High Risk IPs         : {len(high_risk)}\n")
        f.write(f"Threat Level          : {risk}\n\n")
        f.write(f"Brute Force Attacks : {len(bruteforce_attacks)}\n\n")
        f.write("Top Attacker IPs\n")
        f.write("-" * 30 + "\n")
        for ip, count in sorted(ip_summary.items(), key=lambda x: x[1], reverse=True):
            f.write(f"{ip} : {count} attempts\n")

    # --- Visualizations (existing visualization.py / charts.py, unmodified) -
    generate_map(results, os.path.join(OUTPUT_FOLDER, "world_map.html"))
    generate_top_attackers_chart(ip_summary, os.path.join(OUTPUT_FOLDER, "top_attackers.png"))
    generate_country_chart(country_summary, os.path.join(OUTPUT_FOLDER, "country_distribution.png"))

    # --- Original standalone dashboard.html + PDF (existing modules) --------
    generate_dashboard(
        results, ip_summary, country_summary, high_risk,
        bruteforce_attacks, risk, mitre_data,
        os.path.join(OUTPUT_FOLDER, "dashboard.html"),
    )
    generate_pdf(
        os.path.join(OUTPUT_FOLDER, "security_report.pdf"),
        results, ip_summary, country_summary, high_risk,
        bruteforce_attacks, risk, mitre_data,
    )

    # --- Build a JSON-serializable summary for the web UI -------------------
    top_ips = sorted(ip_summary.items(), key=lambda x: x[1], reverse=True)[:15]
    country_list = sorted(country_summary.items(), key=lambda x: x[1], reverse=True)

    bruteforce_serialized = [
        {
            "ip": a["ip"],
            "attempts": a["attempts"],
            "start": a["start"].strftime("%Y-%m-%d %H:%M:%S"),
            "end": a["end"].strftime("%Y-%m-%d %H:%M:%S"),
            "severity": a["severity"],
        }
        for a in sorted(bruteforce_attacks, key=lambda x: x["attempts"], reverse=True)
    ]

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for a in bruteforce_attacks:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    map_points = [
        {"ip": r["ip"], "country": r["country"], "city": r["city"], "lat": r["lat"], "lon": r["lon"]}
        for r in results if r["lat"] is not None and r["lon"] is not None
    ]

    summary = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source_files": source_labels,
        "threat_level": risk,
        "total_attempts": len(results),
        "unique_ips": len(ip_summary),
        "countries": len(country_summary),
        "high_risk_count": len(high_risk),
        "bruteforce_count": len(bruteforce_attacks),
        "mitre_count": len(mitre_data),
        "top_ips": top_ips,
        "country_summary": country_list,
        "bruteforce_attacks": bruteforce_serialized,
        "mitre_data": mitre_data,
        "severity_counts": severity_counts,
        "map_points": map_points,
        "map_marker_count": len(map_points),
    }

    with open(LATEST_ANALYSIS_PATH, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    LATEST_ANALYSIS = summary
    return summary


# ---------------------------------------------------------------------------
# Page routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html", analysis=load_latest_analysis())


@app.route("/upload")
def upload_page():
    return render_template("upload.html", analysis=load_latest_analysis())


@app.route("/analyze", methods=["POST"])
def analyze():
    use_sample = request.form.get("use_sample") == "1"
    saved_paths = []
    labels = []

    try:
        if use_sample:
            for name in ("ssh_logs.txt", "demo_logs.txt"):
                p = os.path.join(SAMPLE_LOG_FOLDER, name)
                if os.path.exists(p):
                    saved_paths.append(p)
                    labels.append(name + " (sample)")
        else:
            files = request.files.getlist("logfiles")
            files = [f for f in files if f and f.filename]
            if not files:
                return jsonify({"ok": False, "error": "Please choose at least one log file, or use sample data."}), 400

            for file in files:
                if not allowed_file(file.filename):
                    return jsonify({"ok": False, "error": f"'{file.filename}' must be a .txt or .log file."}), 400
                filename = secure_filename(file.filename)
                unique_name = f"{uuid.uuid4().hex[:8]}_{filename}"
                dest = os.path.join(app.config["UPLOAD_FOLDER"], unique_name)
                file.save(dest)
                saved_paths.append(dest)
                labels.append(filename)

        summary = run_analysis(saved_paths, labels)
        return jsonify({"ok": True, "redirect": url_for("dashboard_page")})

    except ValueError as ve:
        return jsonify({"ok": False, "error": str(ve)}), 400
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Analysis failed: {exc}"}), 500


@app.route("/dashboard")
def dashboard_page():
    return render_template("dashboard.html", analysis=load_latest_analysis())


@app.route("/map")
def map_page():
    return render_template("map.html", analysis=load_latest_analysis())


@app.route("/charts")
def charts_page():
    return render_template("charts.html", analysis=load_latest_analysis())


@app.route("/bruteforce")
def bruteforce_page():
    return render_template("bruteforce.html", analysis=load_latest_analysis())


@app.route("/mitre")
def mitre_page():
    return render_template(
        "mitre.html",
        analysis=load_latest_analysis(),
        descriptions=MITRE_DESCRIPTIONS,
    )


@app.route("/reports")
def reports_page():
    analysis = load_latest_analysis()
    files_info = {}
    for key, (filename, _) in REPORT_FILES.items():
        path = os.path.join(OUTPUT_FOLDER, filename)
        if os.path.exists(path):
            size_kb = round(os.path.getsize(path) / 1024, 1)
            mtime = datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M:%S")
            files_info[key] = {"filename": filename, "size_kb": size_kb, "mtime": mtime}
    return render_template("reports.html", analysis=analysis, files_info=files_info)


@app.route("/about")
def about_page():
    return render_template("about.html", analysis=load_latest_analysis())


# ---------------------------------------------------------------------------
# File serving
# ---------------------------------------------------------------------------
@app.route("/download/<report_key>")
def download_report(report_key):
    if report_key not in REPORT_FILES:
        abort(404)
    filename, _ = REPORT_FILES[report_key]
    path = os.path.join(OUTPUT_FOLDER, filename)
    if not os.path.exists(path):
        flash("That report hasn't been generated yet — run an analysis first.")
        return redirect(url_for("reports_page"))
    return send_file(path, as_attachment=True, download_name=filename)


@app.route("/output/<path:filename>")
def output_file(filename):
    # Used to embed the existing Folium world_map.html in an iframe.
    return send_from_directory(OUTPUT_FOLDER, filename)


@app.route("/api/analysis")
def api_analysis():
    """Small JSON endpoint used by Chart.js on the client side."""
    return jsonify(load_latest_analysis() or {})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
