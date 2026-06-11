def classify_packet(protocol, dst_port):

    if dst_port == 53:
        return "DNS"

    elif dst_port == 80:
        return "HTTP"

    elif dst_port == 443:
        return "HTTPS"

    elif dst_port == 22:
        return "SSH"

    elif dst_port == 21:
        return "FTP"

    elif dst_port == 23:
        return "TELNET"

    else:
        return "UNKNOWN"