from fastapi import FastAPI

from backend.app.api.routes import router
from backend.app.core.config import settings
from backend.app.modules.identity.routes import router as identity_router
from backend.app.modules.delegation.routes import router as delegation_router
from backend.app.modules.token_exchange.routes import router as token_exchange_router
from backend.app.modules.intent.routes import router as intent_router
from backend.app.modules.approvals.routes import router as approvals_router

app = FastAPI(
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

app.include_router(approvals_router)
