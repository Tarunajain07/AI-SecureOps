import logging
import socket
from typing import Dict, Any, List
import nmap
# Configure logging for the scanner module
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("NmapScanner")
def _generate_mock_scan(ip: str) -> Dict[str, Any]:
    """
    Generates a mock scan result for demonstration and fallback purposes.
    
    Args:
        ip (str): Target IP address.
        
    Returns:
        Dict[str, Any]: Simulated scan data.
    """
    logger.info(f"Generating simulated vulnerability scan results for {ip}.")
    
    # Check if target looks like localhost
    is_localhost = ip in ["127.0.0.1", "localhost", "::1"]
    
    mock_ports = [
        {
            "port": 22,
            "state": "open",
            "service": "ssh",
            "product": "OpenSSH",
            "version": "8.9p1 Ubuntu 3ubuntu0.1",
            "extrainfo": "Ubuntu Linux; protocol 2.0"
        },
        {
            "port": 80,
            "state": "open",
            "service": "http",
            "product": "nginx",
            "version": "1.18.0",
            "extrainfo": ""
        },
        {
            "port": 443,
            "state": "open",
            "service": "https",
            "product": "nginx",
            "version": "1.18.0",
            "extrainfo": ""
        }
    ]
    
    if not is_localhost:
        # Add some other mock ports for external IPs
        mock_ports.append({
            "port": 8080,
            "state": "open",
            "service": "http-proxy",
            "product": "Apache Tomcat",
            "version": "9.0.37",
            "extrainfo": ""
        })
    return {
        "ip": ip,
        "status": "up",
        "hostname": "localhost.localdomain" if is_localhost else f"host-{ip.replace('.', '-')}.net",
        "os_name": "Linux 5.15 (Ubuntu 22.04)" if is_localhost else "Linux 5.4 / Embedded",
        "os_accuracy": "95" if is_localhost else "85",
        "ports": mock_ports,
        "scan_method": "Simulated Scan (Nmap fallback)"
    }
def scan_target(ip: str) -> Dict[str, Any]:
    """
    Performs a port scan, service detection, and OS detection on the specified IP
    using python-nmap. Falls back to a safe mock scan if the nmap binary is missing,
    or if administrative privileges are lacking for OS fingerprinting.
    Args:
        ip (str): The target IP address or hostname to scan.
    Returns:
        Dict[str, Any]: A dictionary containing structured scan results:
                        - ip (str)
                        - status (str)
                        - hostname (str)
                        - os_name (str)
                        - os_accuracy (str)
                        - ports (List[Dict])
                        - scan_method (str)
    """
    # Quick parameter sanitation / local validation
    try:
        socket.gethostbyname(ip)
    except socket.gaierror as e:
        logger.error(f"Invalid host or IP address target: {ip}. Error: {e}")
        return {
            "ip": ip,
            "status": "down",
            "hostname": "Unknown",
            "os_name": "N/A",
            "os_accuracy": "0",
            "ports": [],
            "error": f"Invalid host name or IP address: {e}",
            "scan_method": "None"
        }
    try:
        logger.info(f"Initializing PortScanner for target: {ip}")
        nm = nmap.PortScanner()
        
        # Scan arguments:
        # -sV: Probe open ports to determine service/version info
        # -O: Enable OS detection (requires root privileges on most systems)
        # -F: Fast mode - Scan fewer ports than the default scan
        arguments = "-sV -O -F"
        
        logger.info(f"Running nmap scan with arguments: '{arguments}' on target: {ip}")
        nm.scan(hosts=ip, arguments=arguments)
        
        # If no hosts are returned, nmap could not resolve or ping the host
        if ip not in nm.all_hosts():
            # Try scanning with host discovery disabled (-Pn) as fallback
            logger.warning(f"Host {ip} appeared down during ping probe. Retrying with -Pn...")
            nm.scan(hosts=ip, arguments=f"{arguments} -Pn")
            
        if ip not in nm.all_hosts():
            logger.warning(f"Host {ip} was not detected by Nmap. Returning offline status.")
            return {
                "ip": ip,
                "status": "down",
                "hostname": "Unknown",
                "os_name": "N/A",
                "os_accuracy": "0",
                "ports": [],
                "scan_method": "Nmap CLI (-Pn fallback)"
            }
        host_data = nm[ip]
        
        # Extract OS details safely
        os_name = "Unknown"
        os_accuracy = "0"
        if "osmatch" in host_data and len(host_data["osmatch"]) > 0:
            os_match = host_data["osmatch"][0]
            os_name = os_match.get("name", "Unknown")
            os_accuracy = os_match.get("accuracy", "0")
            
        # Extract parsed ports
        parsed_ports: List[Dict[str, Any]] = []
        protocols = ["tcp", "udp"]
        
        for proto in protocols:
            if proto in host_data:
                port_list = host_data[proto].keys()
                for port in port_list:
                    port_info = host_data[proto][port]
                    parsed_ports.append({
                        "port": int(port),
                        "state": port_info.get("state", "unknown"),
                        "service": port_info.get("name", "unknown"),
                        "product": port_info.get("product", ""),
                        "version": port_info.get("version", ""),
                        "extrainfo": port_info.get("extrainfo", "")
                    })
                    
        hostname = "Unknown"
        if "hostnames" in host_data and len(host_data["hostnames"]) > 0:
            hostname = host_data["hostnames"][0].get("name", "Unknown")
        return {
            "ip": ip,
            "status": host_data.state(),
            "hostname": hostname,
            "os_name": os_name,
            "os_accuracy": os_accuracy,
            "ports": parsed_ports,
            "scan_method": "Live Nmap Port Scanner"
        }
    except nmap.PortScannerError as npe:
        logger.warning(
            f"Nmap CLI executable not found or error occurred: {npe}. "
            "Please ensure Nmap is installed on your system (e.g., 'brew install nmap' or 'apt install nmap'). "
            "Switching to secure simulation mode."
        )
        return _generate_mock_scan(ip)
        
    except Exception as e:
        logger.error(f"Unexpected error running nmap scan: {e}", exc_info=True)
        return _generate_mock_scan(ip)