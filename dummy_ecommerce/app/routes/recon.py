"""
Reconnaissance & Port Scan Discovery Routes
==========================================
Target for MITRE ATT&CK T1046 (Network Service Discovery / Port Scan).
Allows attackers to probe network services, open ports, and sensitive files.
"""

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from dummy_ecommerce.app.sensor import log_security_event

router = APIRouter()

# Common service ports mapped to services
WELL_KNOWN_SERVICES = {
    21: "FTP (File Transfer Protocol)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted Terminal)",
    25: "SMTP (Mail Delivery)",
    53: "DNS (Domain Name Service)",
    80: "HTTP (Web Ingress)",
    443: "HTTPS (Encrypted Web)",
    3306: "MySQL Database",
    5000: "ApexMart Core Web Server",
    5432: "PostgreSQL Database",
    6379: "Redis In-Memory Cache",
    8000: "CyberDefense SOC Gateway",
    8080: "Internal Microservice Proxy",
    8443: "Management SSL Portal",
    27017: "MongoDB NoSQL Store",
}


@router.get("/api/recon/probe-port/{port}")
async def probe_virtual_port(request: Request, port: int):
    """
    Virtual port probe responder.
    Logs a CONNECTION event with the specified destination port.
    Probing 10+ distinct ports within 60s triggers CyberDefense Tier 1 PortScanDetector.
    """
    service_name = WELL_KNOWN_SERVICES.get(port, "Unknown / Dynamic Service")
    status = "OPEN" if port in (80, 443, 3306, 5000, 8080) else "REJECTED"

    await log_security_event(
        request=request,
        event_type="CONNECTION",
        user="-",
        status=status,
        bytes_transferred=64,
        details=f"Port reconnaissance probe targeting port {port} ({service_name})",
        label="PortScan",
        dest_port=port,
    )

    return JSONResponse(
        content={
            "target_port": port,
            "service": service_name,
            "state": status,
            "banner": f"ApexMart Enclave Simulated Service on Port {port}",
        }
    )


# Sensitive file probes that simulate web discovery
PROBE_PATHS = [
    "/.env",
    "/config.json",
    "/backup.sql",
    "/wp-admin",
    "/phpmyadmin",
    "/.git/config",
    "/actuator/env",
    "/api/v1/internal",
    "/server-status",
    "/database_dump.tar.gz",
]


@router.get("/.env")
@router.get("/config.json")
@router.get("/backup.sql")
@router.get("/wp-admin")
@router.get("/phpmyadmin")
@router.get("/.git/config")
@router.get("/actuator/env")
@router.get("/api/v1/internal")
@router.get("/server-status")
@router.get("/database_dump.tar.gz")
async def handle_probe_files(request: Request):
    """Responds to sensitive file probes and flags reconnaissance."""
    path = request.url.path
    await log_security_event(
        request=request,
        event_type="CONNECTION",
        user="-",
        status="REJECTED",
        bytes_transferred=128,
        details=f"Sensitive file discovery attempt: attacker probed {path}",
        label="PortScan",
        dest_port=5000,
    )
    return JSONResponse(status_code=404, content={"error": "NOT_FOUND", "target_path": path})

