

"""FastAPI application entry point for SecurePass Intelligence."""

import os
from contextlib import asynccontextmanager
from typing import Annotated
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env.local")

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from app import auth
from app.ai.advisor import explain_sanitized
from app.core.password_generator import generate_password
from app.database import create_tables, get_db
from app.models import PasswordHistory, User
from app.services.analysis_service import assess_password
from app.simulation.brute_force_demo import search_space
from app.standards.recommendations import standards_dashboard

@asynccontextmanager
async def lifespan(application: FastAPI):
    if os.getenv("APP_ENV", "development").casefold() == "production":
        database_url = os.getenv("DATABASE_URL", "")
        if not database_url.startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
            raise RuntimeError("Production requires a PostgreSQL DATABASE_URL.")
        token_secret = os.getenv("SECUREPASS_AUTH_SECRET", "")
        if len(token_secret.encode("utf-8")) < 32:
            raise RuntimeError("Production requires a SECUREPASS_AUTH_SECRET of at least 32 bytes.")
    auth.history_limit()
    create_tables()
    yield


app = FastAPI(
    title="SecurePass Intelligence",
    description="Privacy-conscious password security assessment and education.",
    version="1.1.0",
    lifespan=lifespan,
)

# Exact browser origins are configured on Render. CORS is not authentication.
cors_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv(
        "SECUREPASS_CORS_ORIGINS",
        "http://localhost:8501,http://127.0.0.1:8501",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)
bearer = HTTPBearer(auto_error=False)


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: SecretStr = Field(min_length=1, max_length=1024)
    include_breach_check: bool = False


class PasswordOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    length: int = Field(default=20, ge=8, le=256)
    uppercase: bool = True
    lowercase: bool = True
    numbers: bool = True
    special: bool = True
    exclude_ambiguous: bool = False

    @model_validator(mode="after")
    def require_a_character_group(self) -> "PasswordOptions":
        if not any((self.uppercase, self.lowercase, self.numbers, self.special)):
            raise ValueError("Select at least one character group.")
        return self


class AdvisorMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")
    strength_score: int = Field(ge=0, le=4)
    length_category: str = Field(max_length=16)
    common_pattern_detected: bool
    breach_status: str = Field(max_length=16)
    entropy_category: str = Field(max_length=16)
    pattern_ids: list[Annotated[str, Field(max_length=48)]] = Field(default_factory=list, max_length=10)
    recommendations: list[Annotated[str, Field(max_length=80)]] = Field(default_factory=list, max_length=10)


class AccountRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: SecretStr = Field(min_length=15, max_length=1024)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: SecretStr = Field(min_length=1, max_length=1024)


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: SecretStr = Field(min_length=1, max_length=1024)
    new_password: SecretStr = Field(min_length=15, max_length=1024)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Never echo invalid request values, which can contain a password."""
    return JSONResponse(status_code=422, content={"detail": "Invalid request. Check field types and allowed ranges."})


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    """Return no SQL, database URL, credentials, or stored hash details."""
    return JSONResponse(status_code=503, content={"detail": "Account service is temporarily unavailable."})


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    if credentials is None or credentials.scheme.casefold() != "bearer":
        raise HTTPException(status_code=401, detail="Authentication is required.", headers={"WWW-Authenticate": "Bearer"})
    try:
        return auth.user_from_token(db, credentials.credentials)
    except auth.InvalidCredentials:
        raise HTTPException(status_code=401, detail="Authentication is required.", headers={"WWW-Authenticate": "Bearer"}) from None


@app.get("/health", tags=["service"])
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/register", tags=["account"], status_code=201)
def register(request: AccountRequest, db: Annotated[Session, Depends(get_db)]) -> dict[str, object]:
    try:
        user = auth.register_user(db, request.username, request.password.get_secret_value())
    except auth.AccountConflict:
        raise HTTPException(status_code=409, detail="Unable to create an account with those details.") from None
    return {"id": user.id, "username": user.username, "message": "Account created. Sign in to continue."}


@app.post("/auth/login", tags=["account"])
def login(request: LoginRequest, db: Annotated[Session, Depends(get_db)]) -> dict[str, object]:
    try:
        user = auth.authenticate_user(db, request.username, request.password.get_secret_value())
    except auth.InvalidCredentials:
        raise HTTPException(status_code=401, detail="Username or password is incorrect.", headers={"WWW-Authenticate": "Bearer"}) from None
    return {
        "access_token": auth.issue_access_token(user),
        "token_type": "bearer",
        "expires_in": auth.TOKEN_LIFETIME_MINUTES * 60,
        "username": user.username,
    }


@app.get("/auth/me", tags=["account"])
def account(
    user: Annotated[User, Depends(current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, object]:
    previous_count = db.scalar(
        select(func.count()).select_from(PasswordHistory).where(PasswordHistory.user_id == user.id)
    ) or 0
    return {"id": user.id, "username": user.username, "previous_password_count": previous_count}


@app.post("/auth/password", tags=["account"])
def update_password(
    request: PasswordChangeRequest,
    user: Annotated[User, Depends(current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, object]:
    try:
        limit = auth.change_password(
            db, user, request.current_password.get_secret_value(), request.new_password.get_secret_value()
        )
    except auth.InvalidCredentials:
        raise HTTPException(status_code=401, detail="Current password is incorrect.") from None
    except auth.AccountConflict:
        raise HTTPException(status_code=409, detail="Choose a password that has not been used recently.") from None
    return {"message": "Password updated. Sign in again with the new password.", "history_limit": limit}


@app.post("/analyze", tags=["assessment"])
def analyze(request: AnalyzeRequest) -> dict[str, object]:
    return assess_password(request.password.get_secret_value(), request.include_breach_check)


@app.post("/advisor", tags=["assessment"])
def advisor(request: AdvisorMetadata) -> dict[str, object]:
    return explain_sanitized(request.model_dump())


@app.post("/generate", tags=["generation"])
def generate(options: PasswordOptions) -> dict[str, str]:
    return {"password": generate_password(**options.model_dump())}


@app.get("/simulation/search-space", tags=["education"])
def simulation(length: int = Query(default=16, ge=1, le=256), alphabet_size: int = Query(default=94, ge=1, le=256)) -> dict[str, object]:
    return search_space(length, alphabet_size)


@app.get("/standards", tags=["education"])
def standards() -> list[dict[str, object]]:
    return standards_dashboard()
