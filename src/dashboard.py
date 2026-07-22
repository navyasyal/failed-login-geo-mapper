from datetime import datetime


def threat_color(level):
    colors = {
        "LOW": "#2ecc71",
        "MEDIUM": "#f1c40f",
        "HIGH": "#e67e22",
        "CRITICAL": "#e74c3c"
    }
    return colors.get(level.upper(), "#3498db")


def generate_dashboard(
    results,
    ip_summary,
    country_summary,
    high_risk,
    bruteforce_attacks,
    risk,
    mitre_data,
    output_file
):

    # -----------------------------
    # Build Top IP Table
    # -----------------------------

    ip_rows = ""

    for ip, count in sorted(
        ip_summary.items(),
        key=lambda x: x[1],
        reverse=True
    ):

        ip_rows += f"""
        <tr>
            <td>{ip}</td>
            <td>{count}</td>
        </tr>
        """

    # -----------------------------
    # Build Country Table
    # -----------------------------

    country_rows = ""

    for country, count in sorted(
        country_summary.items(),
        key=lambda x: x[1],
        reverse=True
    ):

        country_rows += f"""
        <tr>
            <td>{country}</td>
            <td>{count}</td>
        </tr>
        """

    # -----------------------------
    # Build Brute Force Table
    # -----------------------------

    bruteforce_rows = ""

    if bruteforce_attacks:

        for attack in bruteforce_attacks:

            color = "#f1c40f"

            if attack["severity"] == "HIGH":
                color = "#e67e22"

            elif attack["severity"] == "CRITICAL":
                color = "#e74c3c"

            bruteforce_rows += f"""
            <tr>
                <td>{attack['ip']}</td>
                <td>{attack['attempts']}</td>
                <td>{attack['start']}</td>
                <td>{attack['end']}</td>
                <td style="color:{color};font-weight:bold;">
                    {attack['severity']}
                </td>
            </tr>
            """

    else:

        bruteforce_rows = """
        <tr>
            <td colspan="5">No brute-force attacks detected.</td>
        </tr>
        """

    # -----------------------------
    # HTML
    # -----------------------------

    html = f"""
<!DOCTYPE html>

<html>

<head>

<meta charset="UTF-8">

<title>Failed Login Geo-Mapper Dashboard</title>

<link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;600&display=swap" rel="stylesheet">

<style>

* {{
    margin:0;
    padding:0;
    box-sizing:border-box;
}}

body {{
    background:#0f172a;
    color:white;
    font-family:Poppins,sans-serif;
    padding:30px;
}}

.container {{
    max-width:1300px;
    margin:auto;
}}

.header {{
    text-align:center;
    margin-bottom:35px;
}}

.header h1 {{
    font-size:40px;
}}

.header p {{
    color:#cbd5e1;
}}

.cards {{
    display:grid;
    grid-template-columns:repeat(auto-fit,minmax(220px,1fr));
    gap:20px;
    margin-bottom:30px;
}}

.card {{
    background:#1e293b;
    border-radius:12px;
    padding:25px;
    text-align:center;
    box-shadow:0 8px 20px rgba(0,0,0,.35);
}}

.card h2 {{
    font-size:34px;
}}

.card p {{
    color:#94a3b8;
}}

.threat {{
    background:{threat_color(risk)};
    display:inline-block;
    padding:8px 18px;
    border-radius:25px;
    margin-top:10px;
}}

.section {{
    background:#1e293b;
    border-radius:12px;
    padding:25px;
    margin-top:25px;
    box-shadow:0 8px 20px rgba(0,0,0,.35);
}}

.section h2 {{
    margin-bottom:20px;
}}

table {{
    width:100%;
    border-collapse:collapse;
}}

th {{
    background:#334155;
    padding:12px;
}}

td {{
    padding:12px;
    text-align:center;
    border-bottom:1px solid #334155;
}}

tr:hover {{
    background:#273449;
}}

img {{
    width:100%;
    margin-top:20px;
    border-radius:10px;
}}

.button {{
    display:inline-block;
    background:#2563eb;
    color:white;
    padding:14px 28px;
    border-radius:8px;
    text-decoration:none;
    margin-top:15px;
}}

.button:hover {{
    background:#1d4ed8;
}}

.footer {{
    text-align:center;
    color:#94a3b8;
    margin-top:40px;
}}

</style>

</head>

<body>

<div class="container">

<div class="header">

<h1>🛡 Failed Login Geo-Mapper</h1>

<p>Cybersecurity Analysis Dashboard</p>

</div>

<div class="cards">

<div class="card">
<h2>{len(results)}</h2>
<p>Total Failed Attempts</p>
</div>

<div class="card">
<h2>{len(ip_summary)}</h2>
<p>Unique IPs</p>
</div>

<div class="card">
<h2>{len(country_summary)}</h2>
<p>Countries</p>
</div>

<div class="card">
<h2>{len(high_risk)}</h2>
<p>High Risk IPs</p>
</div>

<div class="card">
<h2>{risk}</h2>
<div class="threat">{risk}</div>
</div>

</div>

<div class="section">

<h2>🚨 Top Attacker IPs</h2>

<table>

<tr>

<th>IP Address</th>

<th>Attempts</th>

</tr>

{ip_rows}

</table>

</div>

<div class="section">

<h2>🌍 Attack Distribution By Country</h2>

<table>

<tr>

<th>Country</th>

<th>Attempts</th>

</tr>

{country_rows}

</table>

</div>

<div class="section">

<h2>🚨 Brute Force Detection</h2>

<table>

<tr>

<th>IP Address</th>

<th>Attempts</th>

<th>Start Time</th>

<th>End Time</th>

<th>Severity</th>

</tr>

{bruteforce_rows}

</table>

</div>

<div class="section">

<h2>📊 Visual Analytics</h2>

<h3>Top Attackers</h3>

<img src="top_attackers.png">

<br><br>

<h3>Country Distribution</h3>

<img src="country_distribution.png">

</div>

<div class="section">

<h2>🗺 Interactive World Map</h2>

<a href="world_map.html" class="button">

Open Attack Map

</a>

</div>

<div class="footer">

Generated on {datetime.now().strftime("%d %B %Y %H:%M:%S")}<br>

Failed Login Geo-Mapper

</div>

</div>

</body>

</html>
"""

    with open(output_file, "w", encoding="utf-8") as file:
        file.write(html)

    print(f"Dashboard saved to: {output_file}")