# utils/threat_intel.py

MALICIOUS_IPS = {
    "185.220.101.1",
    "45.95.147.236",
    "91.219.236.222"
}

SUSPICIOUS_PORTS = {
    23,     # Telnet
    4444,   # Backdoor
    1337,   # Common hacker port
    6667    # IRC
}


def check_ip_reputation(ip):
    if ip in MALICIOUS_IPS:
        return "MALICIOUS"
    return "SAFE"


def check_port_reputation(port):
    if port in SUSPICIOUS_PORTS:
        return "SUSPICIOUS"
    return "NORMAL"