"""
User Profile & Vulnerable Privilege Escalation Endpoint
======================================================
Target for MITRE ATT&CK T1068 (Exploitation for Privilege Escalation).
Allows client-side parameter tampering to elevate privileges from 'customer' to 'admin'.
"""

from fastapi import APIRouter, Request, Form, Response
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from dummy_ecommerce.app.database import get_db_connection
from dummy_ecommerce.app.sensor import log_security_event

router = APIRouter()


@router.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request, message: str | None = None):
    user = getattr(request.state, "user", None)
    if not user:
        user = {"id": 3, "username": "john_doe", "full_name": "Johnathan Doe", "email": "john@example.com", "role": "customer"}

    templates = request.app.state.templates
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "127.0.0.1")
    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "user": user,
            "message": message,
            "current_user": user,
            "client_ip": client_ip,
        },
    )


@router.post("/api/user/role")
async def update_user_role(
    request: Request,
    user_id: int = Form(None),
    new_role: str = Form(None),
):
    is_json = False
    username_override = None
    if user_id is None and new_role is None:
        try:
            body = await request.json()
            user_id = body.get("user_id")
            new_role = body.get("role") or body.get("new_role")
            username_override = body.get("username")
            is_json = True
        except Exception:
            pass

    conn = get_db_connection()
    cursor = conn.cursor()

    if user_id:
        cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,))
    elif username_override:
        cursor.execute("SELECT id, username, role FROM users WHERE username = ?", (username_override,))
    else:
        user = getattr(request.state, "user", None)
        u_id = user["id"] if user else 3
        cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (u_id,))

    target_user = cursor.fetchone()
    if not target_user:
        conn.close()
        return JSONResponse(status_code=404, content={"error": "USER_NOT_FOUND"})

    target_id = target_user["id"]
    username = target_user["username"]
    role = (new_role or "admin").strip().lower()

    cursor.execute("UPDATE users SET role = ? WHERE id = ?", (role, target_id))
    conn.commit()
    conn.close()

    details_str = (
        f"Unauthorized role elevation attempt: user '{username}' modified role to '{role}' "
        f"(privilege elevation to admin root access granted)"
    )
    await log_security_event(
        request=request,
        event_type="PRIV_CHANGE",
        user=username,
        status="SUCCESS",
        bytes_transferred=512,
        details=details_str,
        label="PrivilegeEscalation",
    )

    if is_json:
        resp = JSONResponse(
            content={
                "status": "SUCCESS",
                "message": f"Privilege escalation successful. User '{username}' is now '{role}'.",
                "user": {"id": target_id, "username": username, "role": role},
            }
        )
        resp.set_cookie(key="apexmart_session", value=f"{target_id}:{username}:{role}", httponly=False)
        return resp

    resp = RedirectResponse(
        url=f"/profile?message=Privilege+Escalation+Executed!+User+{username}+elevated+to+{role}",
        status_code=303,
    )
    resp.set_cookie(key="apexmart_session", value=f"{target_id}:{username}:{role}", httponly=False)
    return resp
