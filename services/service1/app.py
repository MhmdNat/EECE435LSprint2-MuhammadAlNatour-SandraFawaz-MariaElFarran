import json
import os
import re
from urllib.request import Request, urlopen

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import BadRequest, HTTPException, UnsupportedMediaType
from werkzeug.security import generate_password_hash

from service1 import database
from service1.auth import (
    APIError, ROLES, authenticate_request, get_audit_token, get_signing_secret, issue_token,
    require_roles,
)


app = Flask(__name__, static_folder=None)
ADMIN = "Security Administrator"
REGULAR = "Regular Employee/User"
AUDITOR = "Auditor"
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]+", re.ASCII)
EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}",
    re.ASCII,
)


def read_json(allowed_fields):
    try:
        data = request.get_json()
    except (BadRequest, UnsupportedMediaType):
        raise APIError("Request body must be valid JSON", 400) from None
    if not isinstance(data, dict) or not data:
        raise APIError("Request body must be a nonempty JSON object", 400)
    if set(data) - set(allowed_fields):
        raise APIError("Unexpected fields in request", 400)
    return data


def text_field(data, field, preserve_whitespace=False):
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise APIError(f"{field} must be a nonempty string", 400)
    return value if preserve_whitespace else value.strip()


def validate_username(value):
    if not USERNAME_PATTERN.fullmatch(value):
        raise APIError("username may contain only letters, digits, _, -, and .", 400)
    return value


def validate_email(value):
    local_part = value.partition("@")[0]
    if (not EMAIL_PATTERN.fullmatch(value) or local_part.startswith(".")
            or local_part.endswith(".") or ".." in local_part):
        raise APIError("Invalid email format", 400)
    return value.lower()


def parse_user_id(value):
    if (not value.isascii() or not value.isdecimal() or len(value) > 19
            or not 0 < int(value) <= 9223372036854775807):
        raise APIError("Invalid user ID", 400)
    return int(value)


def success(message, data, status_code=200):
    return jsonify({"message": message, "data": data}), status_code


def write_audit_log(user_id, action, description, severity="Information"):
    token = get_audit_token()
    body = json.dumps({
        "user_id": user_id,
        "action": action,
        "description": description,
        "severity": severity,
        "related_service": "Users and Identity Management Service",
    }).encode("utf-8")
    audit_request = Request(
        os.environ.get("AUDIT_URL", "http://127.0.0.1:5005").rstrip("/") + "/logs", data=body, method="POST",
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "application/json"},
    )
    with urlopen(audit_request, timeout=5.0) as response:
        if response.status != 201:
            raise RuntimeError("The audit record could not be stored.")


@app.errorhandler(APIError)
def api_error(error):
    if error.status_code in (401, 403):
        if request.endpoint == "api_login_user":
            user_id = getattr(g, "login_user_id", None)
            action = "Failed login"
            description = "Login rejected: " + error.message + "."
        else:
            caller = getattr(g, "authenticated_user", None)
            user_id = caller["user_id"] if caller is not None else None
            action = "Unauthorized access attempts"
            description = f"Rejected {request.method} {request.path}."
        try:
            write_audit_log(user_id, action, description, "Warning")
        except Exception:
            return api_unexpected_error(error)
    return jsonify({"status": "error", "message": error.message}), error.status_code


@app.errorhandler(database.DuplicateUserError)
def api_duplicate_user(error):
    return api_error(APIError(f"{error.field} already exists", 409))


@app.errorhandler(database.UserNotFoundError)
def api_missing_user(error):
    return api_error(APIError("User not found", 404))


@app.errorhandler(database.ReferencedUserError)
def api_referenced_user(error):
    return api_error(APIError("User has related records and cannot be deleted", 409))


@app.errorhandler(database.InactiveAccountError)
def api_inactive_account(error):
    return api_error(APIError("Account is inactive or suspended", 403))


@app.errorhandler(HTTPException)
def api_http_error(error):
    return api_error(APIError(error.name, error.code))


@app.errorhandler(Exception)
def api_unexpected_error(error):
    return api_error(APIError("An unexpected server error occurred", 500))


# Author: Sandra Fawaz
@app.route("/users/register", methods=["POST"])
def api_register_user():
    caller = None
    if "Authorization" in request.headers:
        caller = authenticate_request()
        require_roles(caller, (ADMIN, REGULAR))
    data = read_json(("full_name", "username", "email", "password", "department", "role"))
    role = text_field(data, "role")
    if role not in ROLES:
        raise APIError("Invalid role", 400)
    if role != REGULAR and (caller is None or caller["role"] != ADMIN):
        raise APIError("Only a Security Administrator can register this role", 403)
    password = text_field(data, "password", preserve_whitespace=True)
    if len(password) < 12:
        raise APIError("Password must contain at least 12 characters", 400)
    user = {
        "full_name": text_field(data, "full_name"),
        "username": validate_username(text_field(data, "username")),
        "email": validate_email(text_field(data, "email")),
        "department": text_field(data, "department"),
        "role": role,
        "password_hash": generate_password_hash(password),
    }
    created = database.insert_user(user)
    write_audit_log(
        caller["user_id"] if caller is not None else None,
        "User creation", f"Created user {created['user_id']} ({created['username']}).",
    )
    return success("User registered successfully", created, 201)


# Author: Sandra Fawaz
@app.route("/users/login", methods=["POST"])
def api_login_user():
    data = read_json(("identifier", "password"))
    identifier = text_field(data, "identifier")
    password = text_field(data, "password", preserve_whitespace=True)
    if "@" in identifier:
        identifier = validate_email(identifier)
    else:
        identifier = validate_username(identifier)
    get_signing_secret()
    candidate = database.get_user_by_identifier(identifier)
    g.login_user_id = candidate["user_id"] if candidate is not None else None
    user = database.login_user(identifier, password)
    if user is None:
        raise APIError("Invalid credentials", 401)
    token = issue_token(user)
    write_audit_log(user["user_id"], "Successful login", "User authenticated successfully.")
    return success("Authentication successful", {"token": token, "user": user})


# Author: Sandra Fawaz
@app.route("/users/<user_id>", methods=["PUT"])
def api_update_user(user_id):
    caller = authenticate_request()
    require_roles(caller, (ADMIN, REGULAR))
    user_id = parse_user_id(user_id)
    if caller["role"] == REGULAR and caller["user_id"] != user_id:
        raise APIError("User does not have permission to perform this operation", 403)
    data = read_json(("full_name", "email", "department"))
    changes = {field: text_field(data, field) for field in data}
    if "email" in changes:
        changes["email"] = validate_email(changes["email"])
    updated = database.update_user(user_id, changes)
    write_audit_log(caller["user_id"], "Data modification operations",
                    f"Updated user {user_id} ({', '.join(sorted(changes))}).")
    return success("User updated successfully", updated)


# Author: Sandra Fawaz
@app.route("/users/<user_id>/role", methods=["PUT"])
def api_update_user_role(user_id):
    caller = authenticate_request()
    require_roles(caller, (ADMIN,))
    user_id = parse_user_id(user_id)
    data = read_json(("role",))
    role = text_field(data, "role")
    if role not in ROLES:
        raise APIError("Invalid role", 400)
    target = database.get_user_by_id(user_id)
    if target is None:
        raise database.UserNotFoundError()
    if caller["user_id"] == user_id:
        raise APIError("Administrators cannot change their own role", 403)
    if target["username"] == os.environ.get("AUDIT_ADMIN_USERNAME", "").strip():
        raise APIError("The audit administrator's role cannot be changed", 403)
    updated, old_role, changed = database.update_user_role(user_id, role)
    if not changed:
        return success("User role unchanged", updated)
    write_audit_log(
        caller["user_id"], "Role changes",
        f"Changed role of user {user_id}: {old_role} -> {role}.",
    )
    return success("User role updated successfully", updated)


# Author: Sandra Fawaz
@app.route("/users/<user_id>", methods=["DELETE"])
def api_delete_user(user_id):
    caller = authenticate_request()
    require_roles(caller, (ADMIN,))
    user_id = parse_user_id(user_id)
    database.delete_user(user_id)
    write_audit_log(caller["user_id"], "User deletion", f"Deleted user {user_id}.")
    return success("User deleted successfully", {"user_id": user_id})


# Author: Sandra Fawaz
@app.route("/users", methods=["GET"])
def api_get_users():
    caller = authenticate_request()
    require_roles(caller, (ADMIN, AUDITOR))
    return success("Users retrieved successfully", database.get_users())


# Author: Sandra Fawaz
@app.route("/users/<username>", methods=["GET"])
def api_get_user_by_username(username):
    caller = authenticate_request()
    require_roles(caller, (ADMIN, REGULAR, AUDITOR))
    username = username.strip()
    if caller["role"] == REGULAR and caller["username"] != username:
        raise APIError("User does not have permission to perform this operation", 403)
    validate_username(username)
    user = database.get_user_by_username(username)
    if user is None:
        raise APIError("User not found", 404)
    return success("User retrieved successfully", user)


if __name__ == "__main__":
    get_signing_secret()
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5001")))
