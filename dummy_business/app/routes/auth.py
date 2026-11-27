"""
Authentication Routes (Login, Registration & Vulnerable Controls)
=================================================================
No rate limiting or account lockout is enforced on /api/auth/login (brute-force vulnerable),
and /api/auth/register allows anyone to create standard customer accounts.
"""

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from app.database import get_db_connection, hash_password, verify_password
from app.sensor import CyberDefenseSensor, log_security_event

router = APIRouter()


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str | None = None, message: str | None = None):
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "error": error,
            "message": message,
            "current_user": getattr(request.state, "user", None),
        },
    )


@router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request, error: str | None = None):
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="register.html",
        context={
            "error": error,
            "current_user": getattr(request.state, "user", None),
        },
    )


@router.post("/api/auth/register")
async def handle_register(
    request: Request,
    username: str = Form(None),
    password: str = Form(None),
    full_name: str = Form(None),
    email: str = Form(None),
):
    is_json = False
    if username is None:
        try:
            body = await request.json()
            username = body.get("username", "")
            password = body.get("password", "")
            full_name = body.get("full_name", "")
            email = body.get("email", "")
            is_json = True
        except Exception:
            pass

    username = (username or "").strip()
    password = (password or "").strip()
    full_name = (full_name or username).strip()
    email = (email or f"{username}@example.com").strip()

    if not username or not password:
        return JSONResponse(status_code=400, content={"error": "Username and password required"})

    conn = get_db_connection()
    cursor = conn.cursor()
    existing = cursor.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing:
        conn.close()
        if is_json:
            return JSONResponse(status_code=409, content={"error": "USERNAME_EXISTS"})
        return RedirectResponse(url="/register?error=Username+already+exists", status_code=303)

    cursor.execute(
        "INSERT INTO users (username, password, full_name, email, role) VALUES (?, ?, ?, ?, 'customer')",
        (username, hash_password(password), full_name, email),
    )
    user_id = cursor.lastrowid
    conn.commit()
    conn.close()

    await log_security_event(
        request=request,
        event_type="AUTH_LOGIN",
        user=username,
        status="SUCCESS",
        bytes_transferred=256,
        details=f"New customer account registered: '{username}'",
        label="BENIGN",
    )

    cookie_val = f"{user_id}:{username}:customer"
    if is_json:
        resp = JSONResponse(
            status_code=201,
            content={"status": "CREATED", "user": {"id": user_id, "username": username, "role": "customer"}},
        )
        resp.set_cookie(key="apexmart_session", value=cookie_val, httponly=False)
        return resp

    resp = RedirectResponse(url="/profile", status_code=303)
    resp.set_cookie(key="apexmart_session", value=cookie_val, httponly=False)
    return resp


@router.post("/api/auth/login")
async def handle_login(
    request: Request,
    username: str = Form(None),
    password: str = Form(None),
):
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

    # Check if SOC suspended this account
    if CyberDefenseSensor.instance and CyberDefenseSensor.instance.is_account_suspended(username):
        return JSONResponse(
            status_code=403,
            content={"error": "ACCOUNT_SUSPENDED", "message": f"Account '{username}' has been suspended by security."},
        )

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, password, full_name, email, role FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()

    if not user or not verify_password(password, user["password"]):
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
                content={"error": "INVALID_CREDENTIALS", "message": f"Authentication failed for '{username}'"},
            )
        return RedirectResponse(url=f"/login?error=Invalid+username+or+password", status_code=303)

    await log_security_event(
        request=request,
        event_type="AUTH_LOGIN",
        user=username,
        status="SUCCESS",
        bytes_transferred=256,
        details=f"Successful login for user '{username}' (Role: {user['role']})",
        label="BENIGN",
    )

    cookie_val = f"{user['id']}:{user['username']}:{user['role']}"
    if is_json:
        resp = JSONResponse(
            content={
                "status": "SUCCESS",
                "message": f"Welcome back, {user['full_name']}",
                "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
            }
        )
        resp.set_cookie(key="apexmart_session", value=cookie_val, httponly=False)
        return resp

    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(key="apexmart_session", value=cookie_val, httponly=False)
    return resp


@router.get("/api/auth/logout")
async def logout():
    resp = RedirectResponse(url="/login?message=You+have+been+signed+out", status_code=303)
    resp.delete_cookie("apexmart_session")
    return resp
