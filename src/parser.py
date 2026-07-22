import re
from datetime import datetime


def extract_failed_ips(log_file):
    """
    Extract only IP addresses (used by existing project).
    """

    pattern = r"Failed password.*from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)"

    ips = []

    with open(log_file, "r", encoding="utf-8", errors="ignore") as file:

        for line in file:

            match = re.search(pattern, line)

            if match:
                ips.append(match.group(1))

    return ips


def extract_failed_events(log_file):
    """
    Extract complete failed login events.
    """

    pattern = (
        r"^(?P<month>\w+)\s+"
        r"(?P<day>\d+)\s+"
        r"(?P<time>\d+:\d+:\d+).*?"
        r"Failed password.*?"
        r"user\s+(?P<user>\S+)\s+"
        r"from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
    )

    events = []

    with open(log_file, "r", encoding="utf-8", errors="ignore") as file:

        for line in file:

            match = re.search(pattern, line)

            if match:

                timestamp = datetime.strptime(
                    f"{match.group('month')} "
                    f"{match.group('day')} "
                    f"{match.group('time')} "
                    f"2026",
                    "%b %d %H:%M:%S %Y"
                )

                events.append({

                    "timestamp": timestamp,

                    "username": match.group("user"),

                    "ip": match.group("ip")

                })

    return events