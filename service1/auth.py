import os
from datetime import datetime, timedelta, timezone

import jwt
from flask import request

from service1.database import get_user_by_id


ROLES = (
    "Security Administrator", "Security Analyst", "Regular Employee/User", "Auditor"
)


class APIError(Exception):
    def __init__(self, message, status_code):
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def get_signing_secret():
    secret = os.environ.get("JWT_SECRET")
    if not secret or secret == "replace-with-a-random-secret-before-running":
        raise RuntimeError("Set JWT_SECRET before running the service.")
    return secret


def issue_token(user):
    issued_at = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": str(user["user_id"]), "username": user["username"],
         "role": user["role"], "iat": issued_at,
         "exp": issued_at + timedelta(hours=1)},
        get_signing_secret(), algorithm="HS256",
    )


def authenticate_request():
    header = request.headers.get("Authorization", "")
    if not header:
        raise APIError("Authentication required", 401)
    parts = header.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise APIError("Invalid or expired token", 401)
    secret = get_signing_secret()
    try:
        claims = jwt.decode(
            parts[1], secret, algorithms=["HS256"],
            options={"require": ["sub", "username", "role", "iat", "exp"]},
        )
    except (jwt.InvalidTokenError, TypeError, ValueError, OverflowError):
        raise APIError("Invalid or expired token", 401) from None
    subject = claims.get("sub")
    if (not isinstance(subject, str) or not subject.isascii()
            or not subject.isdecimal() or len(subject) > 19
            or not 0 < int(subject) <= 9223372036854775807
            or not isinstance(claims.get("username"), str)
            or claims.get("role") not in ROLES):
        raise APIError("Invalid or expired token", 401)
    user = get_user_by_id(int(subject))
    if user is None or user["username"] != claims["username"]:
        raise APIError("Invalid or expired token", 401)
    if user["account_status"] != "Active":
        raise APIError("Account is inactive or suspended", 403)
    return user


def require_roles(user, allowed_roles):
    if user["role"] not in allowed_roles:
        raise APIError("User does not have permission to perform this operation", 403)
