"""
ApexMart Storefront Web Application
===================================
Independent dummy business used for live demonstration with CyberDefense SOAR.
"""

from contextlib import asynccontextmanager
import logging
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware

from dummy_ecommerce.app.config import BASE_DIR, SOC_URL, PORT
from dummy_ecommerce.app.database import init_db
from dummy_ecommerce.app.sensor import CyberDefenseSensor
from dummy_ecommerce.app.routes import auth, products, profile, admin, recon

logger = logging.getLogger("apexmart.app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize SQLite database and seed initial data
    init_db()
    logger.info("ApexMart Storefront database initialized.")
    yield
    logger.info("ApexMart Storefront shutting down.")


def create_app() -> FastAPI:
    app = FastAPI(
        title="ApexMart Storefront",
        description="Demo Target Enclave for CyberDefense SOAR-Lite",
        version="1.0.0",
        lifespan=lifespan,
    )

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Attach CyberDefense Security Sensor & Containment Middleware
    app.add_middleware(CyberDefenseSensor, soc_url=SOC_URL)

    # Session Resolver Middleware (Extracts logged in user from cookie)
    @app.middleware("http")
    async def session_middleware(request: Request, call_next):
        cookie = request.cookies.get("apexmart_session")
        request.state.user = None
        if cookie and ":" in cookie:
            parts = cookie.split(":")
            if len(parts) >= 3:
                request.state.user = {
                    "id": int(parts[0]),
                    "username": parts[1],
                    "role": parts[2],
                }
        response = await call_next(request)
        return response

    # Templates
    templates_dir = BASE_DIR / "app" / "templates"
    templates = Jinja2Templates(directory=str(templates_dir))
    app.state.templates = templates

    # Register Route Handlers
    app.include_router(products.router)
    app.include_router(auth.router)
    app.include_router(profile.router)
    app.include_router(admin.router)
    app.include_router(recon.router)

    @app.get("/health")
    async def health():
        return {
            "status": "ONLINE",
            "business": "ApexMart E-Commerce",
            "cyberdefense_soc": SOC_URL,
        }

    return app


app = create_app()

