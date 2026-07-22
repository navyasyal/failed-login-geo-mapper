from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch


def generate_pdf(
    output_file,
    results,
    ip_summary,
    country_summary,
    high_risk,
    bruteforce_attacks,
    risk,
    mitre_data
):

    styles = getSampleStyleSheet()

    doc = SimpleDocTemplate(output_file)

    elements = []

    elements.append(
        Paragraph(
            "<b><font size=20>Failed Login Geo-Mapper Security Report</font></b>",
            styles["Title"]
        )
    )

    elements.append(Spacer(1, 0.3 * inch))

    elements.append(
        Paragraph("<b>Executive Summary</b>", styles["Heading2"])
    )

    elements.append(
        Paragraph(
            f"""
            Total Failed Attempts : {len(results)}<br/>
            Unique Attacker IPs : {len(ip_summary)}<br/>
            Countries Detected : {len(country_summary)}<br/>
            High Risk IPs : {len(high_risk)}<br/>
            Threat Level : <b>{risk}</b>
            """,
            styles["BodyText"]
        )
    )

    elements.append(Spacer(1, 0.2 * inch))

    elements.append(
        Paragraph("<b>Top Attacker IPs</b>", styles["Heading2"])
    )

    data = [["IP Address", "Attempts"]]

    for ip, count in sorted(
            ip_summary.items(),
            key=lambda x: x[1],
            reverse=True):

        data.append([ip, str(count)])

    table = Table(data)

    table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.darkblue),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white),
        ('GRID',(0,0),(-1,-1),1,colors.grey),
        ('BACKGROUND',(0,1),(-1,-1),colors.beige)
    ]))

    elements.append(table)

    elements.append(Spacer(1,0.3*inch))

    elements.append(
        Paragraph("<b>Brute Force Detection</b>", styles["Heading2"])
    )

    brute_data = [
        ["IP","Attempts","Severity"]
    ]

    for attack in bruteforce_attacks:

        brute_data.append([
            attack["ip"],
            str(attack["attempts"]),
            attack["severity"]
        ])

    brute_table = Table(brute_data)

    brute_table.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),colors.red),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white),
        ('GRID',(0,0),(-1,-1),1,colors.black),
        ('BACKGROUND',(0,1),(-1,-1),colors.whitesmoke)
    ]))

    elements.append(brute_table)

    elements.append(Spacer(1,0.3*inch))

    elements.append(
        Paragraph("<b>MITRE ATT&CK Mapping</b>", styles["Heading2"])
    )

    mitre_table_data = [
        ["IP","Technique","ID","Tactic"]
    ]

    for item in mitre_data:

        mitre_table_data.append([
            item["ip"],
            item["technique"],
            item["id"],
            item["tactic"]
        ])

    mitre_table = Table(mitre_table_data)

    mitre_table.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),colors.darkgreen),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white),
        ('GRID',(0,0),(-1,-1),1,colors.grey),
        ('BACKGROUND',(0,1),(-1,-1),colors.beige)
    ]))

    elements.append(mitre_table)

    elements.append(Spacer(1,0.3*inch))

    elements.append(
        Paragraph("<b>Security Recommendations</b>", styles["Heading2"])
    )

    recommendations = """
    • Enable MFA for SSH logins.<br/>
    • Disable root SSH login.<br/>
    • Configure Fail2Ban.<br/>
    • Monitor repeated failed logins.<br/>
    • Block malicious IP addresses.<br/>
    • Review firewall rules regularly.
    """

    elements.append(
        Paragraph(recommendations, styles["BodyText"])
    )

    doc.build(elements)