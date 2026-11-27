"""
ApexMart Storefront Web Application
===================================
Independent e-commerce web application integrated with external security monitoring
strictly via HTTP REST telemetry and WebSocket containment push.
"""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from fastapi.templating import Jinja2Templates

from app.config import BASE_DIR, get_soc_connection_settings
from app.database import init_db
from app.routes import admin, auth, products, profile
from app.sensor import CyberDefenseSensor

logger = logging.getLogger("apexmart.app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("ApexMart Storefront database initialized.")
    if CyberDefenseSensor.instance:
        await CyberDefenseSensor.instance.start_realtime_listener()
    yield
    if CyberDefenseSensor.instance:
        await CyberDefenseSensor.instance.stop_realtime_listener()
    logger.info("ApexMart Storefront shut down.")


def create_app() -> FastAPI:
    app = FastAPI(
        title="ApexMart Storefront",
        description="Enterprise Hardware & Tech E-Commerce Storefront",
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    soc_url, business_id, business_secret = get_soc_connection_settings()
    app.add_middleware(
        CyberDefenseSensor,
        soc_url=soc_url,
        business_id=business_id,
        business_secret=business_secret,
    )

    # Vulnerable unsigned session cookie parser (client-controlled role field)
    @app.middleware("http")
    async def session_middleware(request: Request, call_next):
        cookie = request.cookies.get("apexmart_session")
        request.state.user = None
        if cookie and ":" in cookie:
            parts = cookie.split(":")
            if len(parts) >= 3:
                try:
                    user_id = int(parts[0])
                except ValueError:
                    user_id = 0
                request.state.user = {
                    "id": user_id,
                    "username": parts[1],
                    "role": parts[2],
                }
        return await call_next(request)

    templates_dir = BASE_DIR / "app" / "templates"
    app.state.templates = Jinja2Templates(directory=str(templates_dir))

    app.include_router(products.router)
    app.include_router(auth.router)
    app.include_router(profile.router)
    app.include_router(admin.router)

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots_txt():
        return "User-agent: *\nDisallow: /admin\nDisallow: /api/admin/\nDisallow: /profile\n"

    @app.get("/health")
    async def health():
        return {"status": "ONLINE", "business": "ApexMart E-Commerce"}

    return app


app = create_app()
