import requests
import ipaddress


def is_private_ip(ip):
    """
    Returns True if the IP address is private.
    """
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def lookup_ip(ip):
    """
    Look up geographical information for a public IP.
    """

    if is_private_ip(ip):
        return {
            "ip": ip,
            "country": "Private Network",
            "city": "N/A",
            "lat": None,
            "lon": None
        }

    url = f"http://ip-api.com/json/{ip}"

    try:
        response = requests.get(url, timeout=5)
        data = response.json()

        if data["status"] == "success":
            return {
                "ip": ip,
                "country": data["country"],
                "city": data["city"],
                "lat": data["lat"],
                "lon": data["lon"]
            }

    except Exception:
        pass

    return {
        "ip": ip,
        "country": "Unknown",
        "city": "Unknown",
        "lat": None,
        "lon": None
    }