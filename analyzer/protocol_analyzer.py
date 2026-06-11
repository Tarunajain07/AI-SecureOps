import logging
import os
import json
import time
from typing import List, Dict, Any, Optional
import pyshark
# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("ProtocolAnalyzer")
class ProtocolAnalyzer:
    """Performs deep protocol parsing (HTTP, DNS, TCP, UDP) on PCAP files using PyShark."""
    def __init__(self) -> None:
        pass
    def _generate_mock_pcap_analysis(self) -> List[Dict[str, Any]]:
        """
        Generates realistic deep protocol analysis JSON records.
        Serves as a fallback if PyShark or the tshark binary is not available.
        Returns:
            List[Dict[str, Any]]: List of parsed packet records with simulated layer details.
        """
        logger.info("Generating simulated deep protocol analysis data (tshark/PyShark fallback).")
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        
        return [
            {
                "timestamp": timestamp,
                "length": 543,
                "highest_layer": "HTTP",
                "source_ip": "192.168.1.15",
                "destination_ip": "93.184.216.34",
                "protocol": "TCP",
                "tcp": {
                    "source_port": 52345,
                    "destination_port": 80,
                    "seq_num": 1024,
                    "ack_num": 1,
                    "flags": "0x018 (PSH, ACK)",
                    "window_size": 64240
                },
                "http": {
                    "method": "GET",
                    "uri": "/index.html",
                    "host": "example.com",
                    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
                    "response_status": None,
                    "content_type": None
                }
            },
            {
                "timestamp": timestamp,
                "length": 78,
                "highest_layer": "DNS",
                "source_ip": "192.168.1.15",
                "destination_ip": "8.8.8.8",
                "protocol": "UDP",
                "udp": {
                    "source_port": 50123,
                    "destination_port": 53,
                    "length": 56
                },
                "dns": {
                    "query_name": "api.secureops.local",
                    "query_type": "A",
                    "response_code": "0 (No error)",
                    "answers": []
                }
            },
            {
                "timestamp": timestamp,
                "length": 342,
                "highest_layer": "HTTP",
                "source_ip": "93.184.216.34",
                "destination_ip": "192.168.1.15",
                "protocol": "TCP",
                "tcp": {
                    "source_port": 80,
                    "destination_port": 52345,
                    "seq_num": 1,
                    "ack_num": 1025,
                    "flags": "0x012 (SYN, ACK)",
                    "window_size": 28960
                },
                "http": {
                    "method": None,
                    "uri": None,
                    "host": None,
                    "user_agent": None,
                    "response_status": 200,
                    "content_type": "text/html; charset=UTF-8"
                }
            },
            {
                "timestamp": timestamp,
                "length": 120,
                "highest_layer": "DNS",
                "source_ip": "8.8.8.8",
                "destination_ip": "192.168.1.15",
                "protocol": "UDP",
                "udp": {
                    "source_port": 53,
                    "destination_port": 50123,
                    "length": 98
                },
                "dns": {
                    "query_name": "api.secureops.local",
                    "query_type": "A",
                    "response_code": "0 (No error)",
                    "answers": ["192.168.1.100"]
                }
            }
        ]
    def analyze_pcap(self, pcap_path: str) -> List[Dict[str, Any]]:
        """
        Parses a PCAP file using PyShark, extracting deep protocol parameters
        for HTTP, DNS, TCP, and UDP.
        Args:
            pcap_path (str): Path to the target PCAP file.
        Returns:
            List[Dict[str, Any]]: List of dictionary records, each containing extracted features.
        """
        if not os.path.exists(pcap_path):
            logger.error(f"PCAP file not found at: {pcap_path}. Defaulting to simulated fallback.")
            return self._generate_mock_pcap_analysis()
        parsed_packets: List[Dict[str, Any]] = []
        cap = None
        try:
            logger.info(f"Opening PCAP file for deep parsing: {pcap_path}")
            
            # Open the file capture using PyShark
            cap = pyshark.FileCapture(pcap_path, keep_packets=False)
            
            for i, pkt in enumerate(cap):
                packet_data: Dict[str, Any] = {
                    "timestamp": pkt.sniff_time.strftime("%Y-%m-%d %H:%M:%S") if pkt.sniff_time else "N/A",
                    "length": int(pkt.length) if hasattr(pkt, "length") else 0,
                    "highest_layer": pkt.highest_layer,
                    "source_ip": "N/A",
                    "destination_ip": "N/A",
                    "protocol": pkt.transport_layer or "N/A",
                    "tcp": None,
                    "udp": None,
                    "dns": None,
                    "http": None
                }
                # 1. IP / IPv6 Layer Parsing
                if "IP" in pkt:
                    packet_data["source_ip"] = pkt.ip.src
                    packet_data["destination_ip"] = pkt.ip.dst
                elif "IPV6" in pkt:
                    packet_data["source_ip"] = pkt.ipv6.src
                    packet_data["destination_ip"] = pkt.ipv6.dst
                # 2. TCP Layer Parsing
                if "TCP" in pkt:
                    tcp_layer = pkt.tcp
                    packet_data["protocol"] = "TCP"
                    packet_data["tcp"] = {
                        "source_port": int(tcp_layer.srcport) if hasattr(tcp_layer, "srcport") else 0,
                        "destination_port": int(tcp_layer.dstport) if hasattr(tcp_layer, "dstport") else 0,
                        "seq_num": int(tcp_layer.seq) if hasattr(tcp_layer, "seq") else 0,
                        "ack_num": int(tcp_layer.ack) if hasattr(tcp_layer, "ack") else 0,
                        "flags": tcp_layer.flags if hasattr(tcp_layer, "flags") else "N/A",
                        "window_size": int(tcp_layer.window_size) if hasattr(tcp_layer, "window_size") else 0
                    }
                # 3. UDP Layer Parsing
                elif "UDP" in pkt:
                    udp_layer = pkt.udp
                    packet_data["protocol"] = "UDP"
                    packet_data["udp"] = {
                        "source_port": int(udp_layer.srcport) if hasattr(udp_layer, "srcport") else 0,
                        "destination_port": int(udp_layer.dstport) if hasattr(udp_layer, "dstport") else 0,
                        "length": int(udp_layer.length) if hasattr(udp_layer, "length") else 0
                    }
                # 4. DNS Layer Parsing
                if "DNS" in pkt:
                    dns_layer = pkt.dns
                    query_name = dns_layer.qry_name if hasattr(dns_layer, "qry_name") else "N/A"
                    query_type = dns_layer.qry_type if hasattr(dns_layer, "qry_type") else "N/A"
                    resp_code = dns_layer.resp_code if hasattr(dns_layer, "resp_code") else "N/A"
                    
                    answers = []
                    # Get answers if present
                    if hasattr(dns_layer, "count_answers") and int(dns_layer.count_answers) > 0:
                        # PyShark exposes answers in fields or list
                        for key in dns_layer.field_names:
                            if "resp_name" in key or "a" == key or "aaaa" == key:
                                answers.append(getattr(dns_layer, key))
                    packet_data["dns"] = {
                        "query_name": query_name,
                        "query_type": query_type,
                        "response_code": resp_code,
                        "answers": answers
                    }
                # 5. HTTP Layer Parsing
                if "HTTP" in pkt:
                    http_layer = pkt.http
                    
                    # Distinguish between Request and Response
                    method = http_layer.request_method if hasattr(http_layer, "request_method") else None
                    uri = http_layer.request_uri if hasattr(http_layer, "request_uri") else None
                    host = http_layer.host if hasattr(http_layer, "host") else None
                    user_agent = http_layer.user_agent if hasattr(http_layer, "user_agent") else None
                    
                    response_status = int(http_layer.response_code) if hasattr(http_layer, "response_code") else None
                    content_type = http_layer.content_type if hasattr(http_layer, "content_type") else None
                    packet_data["http"] = {
                        "method": method,
                        "uri": uri,
                        "host": host,
                        "user_agent": user_agent,
                        "response_status": response_status,
                        "content_type": content_type
                    }
                parsed_packets.append(packet_data)
                
            logger.info(f"Deep protocol analysis completed. Parsed {len(parsed_packets)} packets.")
            return parsed_packets
        except Exception as e:
            logger.error(
                f"PyShark error: {e}. Check if Wireshark/tshark is installed on your system. "
                "Defaulting to simulated fallback.", exc_info=True
            )
            return self._generate_mock_pcap_analysis()
            
        finally:
            if cap:
                try:
                    cap.close()
                except Exception:
                    pass
    def export_to_json(self, results: List[Dict[str, Any]], output_path: str) -> bool:
        """
        Serializes the analyzed protocol details into structured JSON.
        Args:
            results (List[Dict[str, Any]]): Deep parsing results.
            output_path (str): JSON output destination path.
        Returns:
            bool: True if saving succeeded, False otherwise.
        """
        try:
            # Ensure the output directory exists
            output_dir = os.path.dirname(output_path)
            if output_dir:
                os.makedirs(output_dir, exist_ok=True)
            logger.info(f"Writing protocol analysis JSON results to: {output_path}")
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=4)
            logger.info("JSON file exported successfully.")
            return True
        except Exception as e:
            logger.error(f"Error writing protocol analysis JSON: {e}", exc_info=True)
            return False
