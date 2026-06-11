import logging
import time
from typing import List, Dict, Any, Optional
from scapy.all import sniff, Packet, IP, TCP, UDP, ICMP, Ether
import random
# Configure logging for the capture module
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("PacketCapture")
class PacketParser:
    """Parses raw Scapy packets to extract structured metadata."""
    @staticmethod
    def parse(packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Parses a Scapy packet and extracts key attributes.
        Args:
            packet (Packet): The raw Scapy packet to parse.
        Returns:
            Optional[Dict[str, Any]]: A dictionary containing packet details,
                                      or None if the packet does not contain IP layer.
        """
        try:
            if not packet.haslayer(IP):
                return None
            ip_layer = packet[IP]
            proto_num = ip_layer.proto
            
            # Determine human-readable protocol and ports
            protocol = "IP"
            src_port: Optional[int] = None
            dst_port: Optional[int] = None
            if packet.haslayer(TCP):
                protocol = "TCP"
                src_port = int(packet[TCP].sport)
                dst_port = int(packet[TCP].dport)
            elif packet.haslayer(UDP):
                protocol = "UDP"
                src_port = int(packet[UDP].sport)
                dst_port = int(packet[UDP].dport)
            elif packet.haslayer(ICMP):
                protocol = "ICMP"
            # Parse timestamp and format it
            packet_time = float(packet.time)
            formatted_time = time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(packet_time)
            )
            # Build metadata dictionary
            metadata = {
                "timestamp": formatted_time,
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "protocol": protocol,
                "src_port": src_port if src_port is not None else "N/A",
                "dst_port": dst_port if dst_port is not None else "N/A",
                "size_bytes": len(packet),
                "summary": packet.summary()
            }
            return metadata
        except Exception as e:
            logger.error(f"Error parsing packet: {e}", exc_info=True)
            return None
class PacketSniffer:
    """Manages packet capture operations from live interfaces or simulated fallbacks."""
    def __init__(self, interface: Optional[str] = None) -> None:
        """
        Initializes the sniffer.
        Args:
            interface (Optional[str]): Network interface to sniff on.
        """
        self.interface = interface
        self.captured_packets: List[Dict[str, Any]] = []
    def _generate_mock_packets(self, count: int) -> List[Packet]:
        """
        Generates realistic mock Scapy packets for simulation fallback.
        Args:
            count (int): Number of mock packets to generate.
        Returns:
            List[Packet]: List of simulated Scapy Packet objects.
        """
        logger.info("Generating simulated packets for dashboard preview.")
        mock_packets: List[Packet] = []
        common_ips = ["192.168.1.10", "192.168.1.15", "8.8.8.8", "10.0.0.5", "172.16.0.4", "1.1.1.1"]
        common_ports = [80, 443, 22, 53, 8080, 123, 445]
        
        for _ in range(count):
            src = random.choice(common_ips)
            dst = random.choice(common_ips)
            while dst == src:
                dst = random.choice(common_ips)
                
            proto = random.choice(["TCP", "UDP", "ICMP"])
            
            # Construct a base Scapy packet
            pkt = Ether()
            if proto == "TCP":
                pkt = pkt / IP(src=src, dst=dst) / TCP(sport=random.choice(common_ports), dport=random.choice(common_ports))
            elif proto == "UDP":
                pkt = pkt / IP(src=src, dst=dst) / UDP(sport=random.choice(common_ports), dport=random.choice(common_ports))
            else:
                pkt = pkt / IP(src=src, dst=dst) / ICMP()
            
            # Artificially assign current time to pkt
            pkt.time = time.time()
            mock_packets.append(pkt)
            
        return mock_packets
    def capture(self, count: int = 20, timeout: int = 10) -> List[Dict[str, Any]]:
        """
        Captures a specified number of packets from the interface.
        Falls back to packet simulation if permissions are denied (e.g., non-root execution).
        Args:
            count (int): Maximum number of packets to capture.
            timeout (int): Timeout duration in seconds.
        Returns:
            List[Dict[str, Any]]: List of parsed packet metadata.
        """
        self.captured_packets.clear()
        
        try:
            logger.info(f"Attempting live capture of {count} packets on interface '{self.interface or 'default'}'...")
            
            # Scapy sniff logic
            # store=False because we parse and store metadata manually
            raw_packets: List[Packet] = []
            
            def packet_callback(pkt: Packet) -> None:
                if len(raw_packets) < count:
                    raw_packets.append(pkt)
            sniff(
                iface=self.interface,
                prn=packet_callback,
                count=count,
                timeout=timeout,
                store=False
            )
            
            # Parse captured packets
            for pkt in raw_packets:
                parsed = PacketParser.parse(pkt)
                if parsed:
                    self.captured_packets.append(parsed)
                    
            logger.info(f"Successfully captured and parsed {len(self.captured_packets)} live packets.")
        except (PermissionError, OSError) as pe:
            logger.warning(
                f"Live sniffing requires administrative (root) privileges: {pe}. "
                "Switching to secure packet simulation mode."
            )
            # Generate simulated packets as a graceful fallback
            mock_raw = self._generate_mock_packets(count)
            for pkt in mock_raw:
                parsed = PacketParser.parse(pkt)
                if parsed:
                    self.captured_packets.append(parsed)
        except Exception as e:
            logger.error(f"Unexpected error during packet capture: {e}", exc_info=True)
            # Final safety fallback
            mock_raw = self._generate_mock_packets(count)
            for pkt in mock_raw:
                parsed = PacketParser.parse(pkt)
                if parsed:
                    self.captured_packets.append(parsed)
        return self.captured_packets


