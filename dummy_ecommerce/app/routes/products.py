"""
Storefront & Order Views
=======================
General e-commerce browsing endpoints for products and orders.
"""

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from dummy_ecommerce.app.database import get_db_connection

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def home_storefront(request: Request):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, category, price, description, stock, image_url FROM products")
    products = [dict(row) for row in cursor.fetchall()]
    conn.close()

    templates = request.app.state.templates
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "127.0.0.1")
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "products": products,
            "current_user": getattr(request.state, "user", None),
            "client_ip": client_ip,
        },
    )


@router.get("/orders", response_class=HTMLResponse)
async def user_orders(request: Request):
    user = getattr(request.state, "user", None)
    user_id = user["id"] if user else 3

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, product_name, amount, status, shipping_address, created_at FROM orders WHERE user_id = ?", (user_id,))
    orders = [dict(row) for row in cursor.fetchall()]
    conn.close()

    templates = request.app.state.templates
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "127.0.0.1")
    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "user": user or {"id": 3, "username": "john_doe", "full_name": "Johnathan Doe", "email": "john@example.com", "role": "customer"},
            "orders": orders,
            "current_user": user,
            "client_ip": client_ip,
        },
    )
