from collections import Counter


def count_ips(results):
    """
    Count failed login attempts for each IP address.
    """

    ip_counter = Counter()

    for item in results:
        ip_counter[item["ip"]] += 1

    return ip_counter


def count_countries(results):
    """
    Count failed login attempts by country.
    """

    country_counter = Counter()

    for item in results:
        country_counter[item["country"]] += 1

    return country_counter


def suspicious_ips(ip_counter, threshold=5):
    """
    Return IPs with failed attempts greater than or equal to threshold.
    """

    suspicious = {}

    for ip, count in ip_counter.items():
        if count >= threshold:
            suspicious[ip] = count

    return suspicious

def calculate_risk(ip_counter):

    highest = max(ip_counter.values())

    if highest >= 50:
        return "CRITICAL"

    elif highest >= 20:
        return "HIGH"

    elif highest >= 10:
        return "MEDIUM"

    else:
        return "LOW"