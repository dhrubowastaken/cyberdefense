"""
Admin Portal & Vulnerable Data Exfiltration Endpoint
===================================================
Target for MITRE ATT&CK T1041 (Data Exfiltration Over C2 / Web Channel).
Exposes bulk sensitive customer PII without encryption or egress volume rate limits.
"""

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from dummy_ecommerce.app.database import get_db_connection
from dummy_ecommerce.app.sensor import log_security_event

router = APIRouter()


@router.get("/admin", response_class=HTMLResponse)
async def admin_portal(request: Request):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, full_name, email, phone, credit_card_mask, ssn_last4, billing_address, account_balance 
        FROM sensitive_customer_records
    """)
    customers = [dict(row) for row in cursor.fetchall()]
    conn.close()

    templates = request.app.state.templates
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "127.0.0.1")
    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "customers": customers,
            "current_user": getattr(request.state, "user", None),
            "client_ip": client_ip,
        },
    )


@router.get("/api/admin/customers/export")
async def export_customer_database(request: Request):
    """
    Vulnerable bulk database extraction endpoint.
    Simulates high-volume egress of classified financial data.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, full_name, email, phone, credit_card_mask, ssn_last4, billing_address, account_balance 
        FROM sensitive_customer_records
    """)
    records = [dict(row) for row in cursor.fetchall()]
    conn.close()

    simulated_bytes = 110_500_000

    await log_security_event(
        request=request,
        event_type="DATA_TRANSFER",
        user=request.state.user["username"] if hasattr(request.state, "user") and request.state.user else "attacker_c2",
        status="SUCCESS",
        bytes_transferred=simulated_bytes,
        details=(
            f"Mass data exfiltration: Unrestricted export of {len(records)} sensitive customer financial records "
            f"(simulated egress volume: 105.3 MB)"
        ),
        label="DataExfiltration",
    )

    return JSONResponse(
        content={
            "status": "EXFILTRATION_SIMULATION_SUCCESS",
            "records_count": len(records),
            "simulated_egress_bytes": simulated_bytes,
            "data": records,
        },
        headers={
            "Content-Disposition": "attachment; filename=apexmart_customer_pii_dump.json",
            "X-Simulated-Payload-Bytes": str(simulated_bytes),
        },
    )
