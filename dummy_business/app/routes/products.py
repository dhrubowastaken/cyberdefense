"""
Storefront & Order Views
========================
Standard e-commerce browsing endpoints for products and customer orders.
"""

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from app.database import get_db_connection

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def home_storefront(request: Request):
    conn = get_db_connection()
    products = [
        dict(row)
        for row in conn.execute(
            "SELECT id, name, category, price, description, stock, image_url FROM products"
        ).fetchall()
    ]
    conn.close()

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"products": products, "current_user": getattr(request.state, "user", None)},
    )


@router.get("/orders", response_class=HTMLResponse)
async def user_orders(request: Request):
    user = getattr(request.state, "user", None)
    if not user:
        return RedirectResponse(url="/login?error=Please+sign+in+to+view+orders", status_code=303)

    conn = get_db_connection()
    orders = [
        dict(row)
        for row in conn.execute(
            "SELECT id, product_name, amount, status, shipping_address, created_at FROM orders WHERE user_id = ?",
            (user["id"],),
        ).fetchall()
    ]
    row = conn.execute(
        "SELECT id, username, full_name, email, role FROM users WHERE id = ?",
        (user["id"],),
    ).fetchone()
    conn.close()

    profile_user = dict(row) if row else user
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={"user": profile_user, "orders": orders, "current_user": user},
    )
