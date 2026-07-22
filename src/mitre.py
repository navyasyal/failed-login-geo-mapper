def map_attack(attack):

    attempts = attack["attempts"]

    if attempts >= 20:
        return {
            "technique": "Password Guessing",
            "id": "T1110.001",
            "tactic": "Credential Access"
        }

    elif attempts >= 10:
        return {
            "technique": "Brute Force",
            "id": "T1110",
            "tactic": "Credential Access"
        }

    else:
        return {
            "technique": "Password Guessing",
            "id": "T1110.001",
            "tactic": "Credential Access"
        }