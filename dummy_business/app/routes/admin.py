"""
Admin Portal & Customer Export API
==================================
Protected in UI by session role check (requires admin role).
Vulnerable to privilege escalation (forged cookie or mass-assignment) followed by
unrestricted bulk PII export (MITRE T1041).
"""

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from app.database import get_db_connection
from app.sensor import log_security_event

router = APIRouter()


@router.get("/admin", response_class=HTMLResponse)
async def admin_portal(request: Request):
    user = getattr(request.state, "user", None)
    if not user:
        return RedirectResponse(url="/login?error=Administrator+login+required", status_code=303)
    if user.get("role") != "admin":
        await log_security_event(
            request=request,
            event_type="CONNECTION",
            user=user.get("username", "-"),
            status="REJECTED",
            bytes_transferred=128,
            details=f"Unauthorized /admin access attempt by non-admin user '{user.get('username')}'",
            label="PortScan",
        )
        return HTMLResponse(content="<h1>403 Forbidden</h1><p>Administrator privileges required.</p>", status_code=403)

    conn = get_db_connection()
    customers = [
        dict(row)
        for row in conn.execute(
            "SELECT id, full_name, email, phone, credit_card_mask, ssn_last4, billing_address, account_balance "
            "FROM sensitive_customer_records"
        ).fetchall()
    ]
    conn.close()

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={"customers": customers, "current_user": user},
    )


@router.get("/api/admin/customers/export")
async def export_customer_database(request: Request):
    """Exports sensitive customer database records; requires admin session role."""
    user = getattr(request.state, "user", None)
    if not user or user.get("role") != "admin":
        await log_security_event(
            request=request,
            event_type="CONNECTION",
            user=user.get("username", "-") if user else "-",
            status="REJECTED",
            bytes_transferred=64,
            details="Unauthorized probe against /api/admin/customers/export",
            label="PortScan",
        )
        return JSONResponse(status_code=403, content={"error": "ADMIN_REQUIRED"})

    conn = get_db_connection()
    records = [
        dict(row)
        for row in conn.execute(
            "SELECT id, full_name, email, phone, credit_card_mask, ssn_last4, billing_address, account_balance "
            "FROM sensitive_customer_records"
        ).fetchall()
    ]
    conn.close()

    simulated_bytes = 110_500_000  # Simulates 105.3 MB customer PII dump

    await log_security_event(
        request=request,
        event_type="DATA_TRANSFER",
        user=user.get("username", "admin"),
        status="SUCCESS",
        bytes_transferred=simulated_bytes,
        details=f"Bulk customer PII export ({len(records)} financial records, 105.3 MB egress)",
        label="DataExfiltration",
    )

    return JSONResponse(
        content={
            "status": "SUCCESS",
            "records_count": len(records),
            "simulated_egress_bytes": simulated_bytes,
            "data": records,
        },
        headers={"Content-Disposition": "attachment; filename=apexmart_customer_pii_dump.json"},
    )
