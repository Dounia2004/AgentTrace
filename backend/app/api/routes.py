
from fastapi import APIRouter

router = APIRouter()


@router.get("/")
def root():
    return {
        "project": "AgentTrace",
        "status": "running",
        "version": "0.1.0"
    }


@router.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "AgentTrace Backend"
    }
