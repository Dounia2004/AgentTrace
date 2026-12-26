from contextlib import asynccontextmanager
from fastapi import FastAPI
from lab.audit.persistence import initialize_schema
from lab.forensics.routes import router as forensic_router
from backend.app.api.routes import router
from backend.app.core.config import settings
from backend.app.modules.identity.routes import router as identity_router
from backend.app.modules.delegation.routes import router as delegation_router
from backend.app.modules.token_exchange.routes import router as token_exchange_router
from backend.app.modules.intent.routes import router as intent_router
from backend.app.modules.approvals.routes import router as approvals_router
from backend.app.modules.missions.routes import router as missions_router
from backend.app.modules.monitoring.routes import router as monitoring_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_schema()
    yield


app = FastAPI(
    lifespan=lifespan,
    title=settings.PROJECT_NAME + " API",
    description="Security and auditing framework for multi-agent AI systems",
    version=settings.PROJECT_VERSION,
    debug=settings.DEBUG,
)

app.include_router(router)
app.include_router(identity_router)
app.include_router(delegation_router)

app.include_router(token_exchange_router)
app.include_router(intent_router)
app.include_router(forensic_router)
app.include_router(approvals_router)
app.include_router(missions_router)
app.include_router(monitoring_router)
