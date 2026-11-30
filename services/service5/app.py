from datetime import date
import os
import re

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import BadRequest, HTTPException, UnsupportedMediaType

import service1.auth as auth
from service5 import database


app = Flask(__name__, static_folder=None)
ADMIN = "Security Administrator"
ANALYST = "Security Analyst"
AUDITOR = "Auditor"
SEVERITIES = ("Information", "Warning", "Error", "Critical")


def read_json():
    try:
        data = request.get_json()
    except (BadRequest, UnsupportedMediaType):
        raise auth.APIError("Request body must be valid JSON", 400) from None
    if not isinstance(data, dict) or not data:
        raise auth.APIError("Request body must be a nonempty JSON object", 400)
    if set(data) - {"user_id", "action", "description", "severity", "related_service"}:
        raise auth.APIError("Unexpected fields in request", 400)
    return data


def text_field(data, field):
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise auth.APIError(f"{field} must be a nonempty string", 400)
    return value.strip()


def parse_id(value, label):
    if (not value.isascii() or not value.isdecimal() or len(value) > 19
            or not 0 < int(value) <= 9223372036854775807):
        raise auth.APIError(f"Invalid {label} ID", 400)
    return int(value)


def validate_severity(value):
    if value not in SEVERITIES:
        raise auth.APIError("Invalid severity", 400)
    return value


def success(message, data, status_code=200):
    return jsonify({"message": message, "data": data}), status_code


@app.errorhandler(auth.APIError)
def api_error(error):
    if error.status_code in (401, 403):
        caller = getattr(g, "authenticated_user", None)
        try:
            database.insert_log({
                "user_id": caller["user_id"] if caller is not None else None,
                "action": "Unauthorized access attempts",
                "description": f"Rejected {request.method} {request.path}.",
                "severity": "Warning",
                "related_service": "Security Audit Logging Service",
            })
        except Exception:
            return api_unexpected_error(error)
    return jsonify({"status": "error", "message": error.message}), error.status_code


@app.errorhandler(database.LogNotFoundError)
def api_missing_log(error):
    return api_error(auth.APIError("Log not found", 404))


@app.errorhandler(database.UserNotFoundError)
def api_missing_user(error):
    return api_error(auth.APIError("User not found", 404))


@app.errorhandler(HTTPException)
def api_http_error(error):
    return api_error(auth.APIError(error.name, error.code))


@app.errorhandler(Exception)
def api_unexpected_error(error):
    return api_error(auth.APIError("An unexpected server error occurred", 500))


# Author: Sandra Fawaz
@app.route("/logs", methods=["POST"])
def api_create_log():
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN,))
    data = read_json()
    if "user_id" not in data:
        raise auth.APIError("user_id is required", 400)
    user_id = data["user_id"]
    if user_id is not None and (
        isinstance(user_id, bool) or not isinstance(user_id, int)
        or not 0 < user_id <= 9223372036854775807
    ):
        raise auth.APIError("Invalid user ID", 400)
    log = {
        "user_id": user_id,
        "action": text_field(data, "action"),
        "description": text_field(data, "description"),
        "severity": validate_severity(text_field(data, "severity")),
        "related_service": text_field(data, "related_service"),
    }
    return success("Log created successfully", database.insert_log(log), 201)


# Author: Sandra Fawaz
@app.route("/logs", methods=["GET"])
def api_get_logs():
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, AUDITOR))
    return success("Logs retrieved successfully", database.get_logs())


# Author: Sandra Fawaz
@app.route("/logs/<log_id>", methods=["GET"])
def api_get_log_by_id(log_id):
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, ANALYST, AUDITOR))
    log_id = parse_id(log_id, "log")
    log = database.get_log_by_id(log_id)
    if log is None:
        raise database.LogNotFoundError()
    return success("Log retrieved successfully", log)


# Author: Sandra Fawaz
@app.route("/logs/search", methods=["GET"])
def api_search_logs():
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, ANALYST, AUDITOR))
    allowed = {"user_id", "date", "action", "severity", "related_service"}
    if set(request.args) - allowed:
        raise auth.APIError("Unexpected search filters", 400)
    if any(len(request.args.getlist(field)) != 1 for field in request.args):
        raise auth.APIError("Each search filter must appear once", 400)
    filters = {field: text_field(request.args, field) for field in request.args}
    if "user_id" in filters:
        filters["user_id"] = parse_id(filters["user_id"], "user")
    if "severity" in filters:
        filters["severity"] = validate_severity(filters["severity"])
    if "date" in filters:
        value = filters["date"]
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise auth.APIError("Invalid date; use YYYY-MM-DD", 400)
        try:
            date.fromisoformat(value)
        except ValueError:
            raise auth.APIError("Invalid date; use YYYY-MM-DD", 400) from None
    return success("Logs retrieved successfully", database.search_logs(filters))


# Author: Sandra Fawaz
@app.route("/logs/<log_id>", methods=["DELETE"])
def api_delete_log(log_id):
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN,))
    log_id = parse_id(log_id, "log")
    database.delete_log(log_id, caller["user_id"])
    return success("Log deleted successfully", {"log_id": log_id})


# Author: Sandra Fawaz
@app.route("/logs/user/<user_id>", methods=["GET"])
def api_get_logs_by_user(user_id):
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, AUDITOR))
    user_id = parse_id(user_id, "user")
    return success("Logs retrieved successfully", database.get_logs_by_user(user_id))


if __name__ == "__main__":
    auth.get_signing_secret()
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5005")))
