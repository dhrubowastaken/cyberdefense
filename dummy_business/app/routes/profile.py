"""
User Profile & Vulnerable Mass-Assignment Update Endpoint
========================================================
Normal profile editor that unintentionally honors client-supplied 'role' fields
without server-side authorization checks (MITRE T1068 / Mass Assignment).
"""

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from app.database import get_db_connection
from app.sensor import log_security_event

router = APIRouter()


@router.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request, message: str | None = None):
    session_user = getattr(request.state, "user", None)
    if not session_user:
        return RedirectResponse(url="/login?error=Please+sign+in+to+view+your+profile", status_code=303)

    conn = get_db_connection()
    row = conn.execute(
        "SELECT id, username, full_name, email, role FROM users WHERE id = ?",
        (session_user["id"],),
    ).fetchone()
    conn.close()

    user = dict(row) if row else session_user
    # Keep session cookie role visible if tampered
    user["role"] = session_user.get("role", user.get("role", "customer"))

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={"user": user, "message": message, "current_user": user},
    )


@router.post("/api/user/profile")
async def update_profile(
    request: Request,
    full_name: str = Form(None),
    email: str = Form(None),
    role: str = Form(None),
):
    """
    Vulnerable Mass Assignment endpoint:
    Updates full_name and email, but blindly accepts `role` if an attacker injects it!
    """
    is_json = False
    if full_name is None and email is None and role is None:
        try:
            body = await request.json()
            full_name = body.get("full_name")
            email = body.get("email")
            role = body.get("role")
            is_json = True
        except Exception:
            pass

    session_user = getattr(request.state, "user", None)
    if not session_user:
        return JSONResponse(status_code=401, content={"error": "AUTHENTICATION_REQUIRED"})

    conn = get_db_connection()
    cursor = conn.cursor()
    db_user = cursor.execute(
        "SELECT id, username, full_name, email, role FROM users WHERE id = ?",
        (session_user["id"],),
    ).fetchone()
    if not db_user:
        conn.close()
        return JSONResponse(status_code=404, content={"error": "USER_NOT_FOUND"})

    new_name = (full_name or db_user["full_name"]).strip()
    new_email = (email or db_user["email"]).strip()
    new_role = (role or db_user["role"]).strip().lower()
    role_changed = new_role != db_user["role"]

    cursor.execute(
        "UPDATE users SET full_name = ?, email = ?, role = ? WHERE id = ?",
        (new_name, new_email, new_role, db_user["id"]),
    )
    conn.commit()
    conn.close()

    if role_changed:
        await log_security_event(
            request=request,
            event_type="PRIV_CHANGE",
            user=db_user["username"],
            status="SUCCESS",
            bytes_transferred=512,
            details=(
                f"Privilege escalation via mass-assignment tampering: user '{db_user['username']}' "
                f"changed role from '{db_user['role']}' to '{new_role}' (admin root access)"
            ),
            label="PrivilegeEscalation",
        )

    cookie_val = f"{db_user['id']}:{db_user['username']}:{new_role}"
    if is_json:
        resp = JSONResponse(
            content={
                "status": "UPDATED",
                "user": {"id": db_user["id"], "username": db_user["username"], "full_name": new_name, "email": new_email, "role": new_role},
            }
        )
        resp.set_cookie(key="apexmart_session", value=cookie_val, httponly=False)
        return resp

    resp = RedirectResponse(url="/profile?message=Profile+updated+successfully", status_code=303)
    resp.set_cookie(key="apexmart_session", value=cookie_val, httponly=False)
    return resp
