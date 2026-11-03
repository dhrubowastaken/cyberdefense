"""
Authentication Routes & Vulnerable Login Endpoint
=================================================
Target for MITRE ATT&CK T1110 (Brute Force / Credential Access).
No rate limiting or account lockouts are enforced.
"""

from fastapi import APIRouter, Request, Response, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from dummy_ecommerce.app.database import get_db_connection
from dummy_ecommerce.app.sensor import log_security_event

router = APIRouter()


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str | None = None, message: str | None = None):
    templates = request.app.state.templates
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "127.0.0.1")
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "error": error,
            "message": message,
            "current_user": getattr(request.state, "user", None),
            "client_ip": client_ip,
        },
    )


@router.post("/api/auth/login")
async def handle_login(
    request: Request,
    response: Response,
    username: str = Form(None),
    password: str = Form(None),
):
    # Support both Form data and JSON payloads for CLI attackers
    is_json = False
    if username is None and password is None:
        try:
            body = await request.json()
            username = body.get("username", "")
            password = body.get("password", "")
            is_json = True
        except Exception:
            pass

    username = (username or "").strip()
    password = (password or "").strip()

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, password, full_name, email, role FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()

    # 1. Failed Authentication (Brute Force Telemetry)
    if not user or user["password"] != password:
        await log_security_event(
            request=request,
            event_type="AUTH_LOGIN",
            user=username or "unknown",
            status="FAILURE",
            bytes_transferred=128,
            details=f"Failed password attempt for user '{username}' on ApexMart portal",
            label="BruteForce",
        )

        if is_json:
            return JSONResponse(
                status_code=401,
                content={"error": "INVALID_CREDENTIALS", "message": f"Authentication failed for user '{username}'"},
            )
        return RedirectResponse(url=f"/login?error=Invalid+username+or+password+for+{username}", status_code=303)

    # 2. Successful Authentication
    await log_security_event(
        request=request,
        event_type="AUTH_LOGIN",
        user=username,
        status="SUCCESS",
        bytes_transferred=256,
        details=f"Successful authentication for user '{username}' (Role: {user['role']})",
        label="BENIGN",
    )

    if is_json:
        resp = JSONResponse(
            content={
                "status": "SUCCESS",
                "message": f"Welcome back, {user['full_name']}",
                "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
            }
        )
        resp.set_cookie(key="apexmart_session", value=f"{user['id']}:{user['username']}:{user['role']}", httponly=False)
        return resp

    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(key="apexmart_session", value=f"{user['id']}:{user['username']}:{user['role']}", httponly=False)
    return resp


@router.get("/api/auth/logout")
async def logout(response: Response):
    resp = RedirectResponse(url="/login?message=You+have+been+logged+out", status_code=303)
    resp.delete_cookie("apexmart_session")
    return resp
