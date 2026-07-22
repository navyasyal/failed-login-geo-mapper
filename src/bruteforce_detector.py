from collections import defaultdict
from datetime import timedelta


def detect_bruteforce(events,
                      threshold=5,
                      window_minutes=5):
    """
    Detect brute-force attacks.

    Default:
        5 failed attempts
        within 5 minutes
    """

    grouped = defaultdict(list)

    for event in events:

        grouped[event["ip"]].append(event["timestamp"])

    attacks = []

    window = timedelta(minutes=window_minutes)

    for ip, timestamps in grouped.items():

        timestamps.sort()

        start = 0

        for end in range(len(timestamps)):

            while timestamps[end] - timestamps[start] > window:

                start += 1

            attempts = end - start + 1

            if attempts >= threshold:

                attacks.append({

                    "ip": ip,

                    "attempts": attempts,

                    "start": timestamps[start],

                    "end": timestamps[end],

                    "severity": (
                        "CRITICAL"
                        if attempts >= 20
                        else "HIGH"
                        if attempts >= 10
                        else "MEDIUM"
                    )

                })

                break

    return attacks