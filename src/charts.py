import matplotlib.pyplot as plt


def generate_top_attackers_chart(ip_summary, output_file):
    """
    Generate a bar chart of the top attacking IPs.
    """

    # Get top 10 IPs
    top_ips = sorted(ip_summary.items(), key=lambda x: x[1], reverse=True)[:10]

    if not top_ips:
        print("No attacker data available for chart.")
        return

    ips = [ip for ip, _ in top_ips]
    counts = [count for _, count in top_ips]

    plt.figure(figsize=(10, 6))
    plt.bar(ips, counts)

    plt.title("Top Attacking IP Addresses")
    plt.xlabel("IP Address")
    plt.ylabel("Failed Login Attempts")
    plt.xticks(rotation=30)
    plt.tight_layout()

    plt.savefig(output_file)
    plt.close()


def generate_country_chart(country_summary, output_file):
    """
    Generate a pie chart of attacks by country.
    """

    if not country_summary:
        print("No country data available.")
        return

    labels = list(country_summary.keys())
    sizes = list(country_summary.values())

    plt.figure(figsize=(8, 8))
    plt.pie(
        sizes,
        labels=labels,
        autopct="%1.1f%%",
        startangle=90
    )

    plt.title("Attack Distribution by Country")
    plt.tight_layout()

    plt.savefig(output_file)
    plt.close()