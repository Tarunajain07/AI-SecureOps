def generate_flags(row):

    flags = []

    traffic = row.get("traffic_type", "UNKNOWN")

    if traffic == "HTTPS":
        flags.append("SAFE")

    elif traffic == "DNS":
        flags.append("NORMAL")

    elif traffic == "SSH":
        flags.append("ADMIN")

    elif traffic == "FTP":
        flags.append("WARNING")

    elif traffic == "TELNET":
        flags.append("HIGH_RISK")

    else:
        flags.append("UNKNOWN")

    return flags
def get_risk_level(traffic_type):
    traffic_type = str(traffic_type).upper()

    if traffic_type in ["HTTPS", "DNS"]:
        return "SAFE"

    elif traffic_type in ["HTTP", "FTP"]:
        return "WARNING"

    elif traffic_type in ["TELNET", "UNKNOWN"]:
        return "DANGER"

    elif traffic_type == "SSH":
        return "ADMIN"

    return "UNKNOWN"