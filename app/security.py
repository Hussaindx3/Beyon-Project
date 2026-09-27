"""Password hashing, password policy and access tokens.

* Passwords are stored only as Argon2id hashes (RFC 9106): slow and memory-hard,
  so stolen hashes are very expensive to crack.
* Password policy follows NIST SP 800-63B-4: long passwords (15+ characters for
  single-factor login), no forced complexity rules, and common passwords blocked.
* Access tokens are signed JWTs (RFC 7519) that expire after 15 minutes. The
  algorithm is fixed on the server, so "alg: none" or algorithm-swap tricks fail
  (RFC 8725).
"""
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import settings

_hasher = PasswordHasher()  # Argon2id, 64 MiB memory, 3 iterations, 4 lanes

# Verifying against this dummy hash when a username does not exist makes a failed
# login take the same time either way, so attackers cannot discover valid usernames.
DUMMY_HASH = _hasher.hash("dummy-password-used-only-for-timing")

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "ran-data-security"
JWT_AUDIENCE = "ran-api"

MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128
COMMON_PASSWORDS = {
    "password", "passwordpassword", "123456789012345", "qwertyuiopasdfg",
    "letmeinletmein1", "welcome12345678", "batelcobatelco1", "adminadminadmin",
}


# --------------------------------------------------------------------------- passwords

def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_problems(password: str, username: str) -> list:
    """Return a list of policy problems (empty list = password accepted)."""
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"must be at most {MAX_PASSWORD_LENGTH} characters")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("is a commonly used password")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if len(set(password)) < 5:
        problems.append("is too repetitive")
    return problems


# --------------------------------------------------------------------------- tokens

def create_access_token(user_id: int, username: str, role: str) -> tuple:
    """Return (token, jti, expires_at)."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.jwt_expire_minutes)
    jti = str(uuid.uuid4())  # unique token ID, used to revoke the token on logout
    claims = {
        "sub": str(user_id), "username": username, "role": role,
        "iat": now, "exp": expires_at, "jti": jti,
        "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
    }
    token = jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm=JWT_ALGORITHM)
    return token, jti, expires_at


def decode_access_token(token: str) -> dict:
    """Validate signature, expiry, issuer and audience. Raises jwt.InvalidTokenError."""
    return jwt.decode(
        token,
        settings.jwt_secret.get_secret_value(),
        algorithms=[JWT_ALGORITHM],          # only this algorithm is ever accepted
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        options={"require": ["exp", "iat", "sub", "jti", "iss", "aud"]},
    )
