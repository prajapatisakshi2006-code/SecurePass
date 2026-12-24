"""Password hashing, account operations, and short-lived signed access tokens."""

import os
from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import PasswordHistory, User

# OWASP's current minimum Argon2id settings: 19 MiB, two iterations, one lane.
password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19_456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)
_development_token_secret = token_urlsafe(48)
TOKEN_LIFETIME_MINUTES = 30


class AccountConflict(ValueError):
    """Account cannot be created or the password was already used."""


class InvalidCredentials(ValueError):
    """Generic authentication failure; does not reveal which field failed."""


def history_limit() -> int:
    try:
        limit = int(os.getenv("SECUREPASS_PASSWORD_HISTORY_LIMIT", "5"))
    except ValueError:
        raise RuntimeError("SECUREPASS_PASSWORD_HISTORY_LIMIT must be an integer.") from None
    if not 1 <= limit <= 24:
        raise RuntimeError("SECUREPASS_PASSWORD_HISTORY_LIMIT must be between 1 and 24.")
    return limit


def _token_secret() -> str:
    return os.getenv("SECUREPASS_AUTH_SECRET") or _development_token_secret


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def password_matches(encoded_hash: str, candidate: str) -> bool:
    try:
        return password_hasher.verify(encoded_hash, candidate)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def register_user(db: Session, username: str, password: str) -> User:
    normalized = username.casefold()
    user = User(username=username, username_normalized=normalized, password_hash=hash_password(password))
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise AccountConflict("Unable to create an account with those details.") from None
    return user


def authenticate_user(db: Session, username: str, password: str) -> User:
    user = db.scalar(select(User).where(User.username_normalized == username.casefold()))
    # Do an Argon2 verification even for unknown names to reduce timing-based
    # username discovery. The throwaway hash is generated once per process.
    if user is None:
        password_matches(_dummy_hash(), password)
        raise InvalidCredentials("Username or password is incorrect.")
    if not password_matches(user.password_hash, password):
        raise InvalidCredentials("Username or password is incorrect.")
    return user


_cached_dummy_hash: str | None = None


def _dummy_hash() -> str:
    global _cached_dummy_hash
    if _cached_dummy_hash is None:
        _cached_dummy_hash = hash_password(token_urlsafe(32))
    return _cached_dummy_hash


def issue_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "ver": user.token_version,
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_LIFETIME_MINUTES),
        "iss": "securepass-intelligence",
    }
    return jwt.encode(payload, _token_secret(), algorithm="HS256")


def user_from_token(db: Session, token: str) -> User:
    try:
        payload = jwt.decode(
            token,
            _token_secret(),
            algorithms=["HS256"],
            issuer="securepass-intelligence",
            options={"require": ["sub", "ver", "iat", "exp", "iss"]},
        )
        user_id = int(payload["sub"])
        token_version = int(payload["ver"])
    except (jwt.PyJWTError, TypeError, ValueError, KeyError):
        raise InvalidCredentials("Authentication is required.") from None
    user = db.get(User, user_id)
    if user is None or user.token_version != token_version:
        raise InvalidCredentials("Authentication is required.")
    return user


def change_password(db: Session, user: User, current_password: str, new_password: str) -> int:
    if not password_matches(user.password_hash, current_password):
        raise InvalidCredentials("Current password is incorrect.")

    old_passwords = db.scalars(
        select(PasswordHistory.password_hash)
        .where(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.created_at.desc(), PasswordHistory.id.desc())
    ).all()
    candidates = [user.password_hash, *old_passwords]
    if any(password_matches(encoded_hash, new_password) for encoded_hash in candidates):
        raise AccountConflict("Choose a password that has not been used recently.")

    db.add(PasswordHistory(user_id=user.id, password_hash=user.password_hash))
    user.password_hash = hash_password(new_password)
    user.token_version += 1  # Revoke all previously issued tokens after change.
    db.flush()

    limit = history_limit()
    rows = db.scalars(
        select(PasswordHistory)
        .where(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.created_at.desc(), PasswordHistory.id.desc())
    ).all()
    for stale_row in rows[limit:]:
        db.delete(stale_row)
    db.commit()
    db.refresh(user)
    return limit
