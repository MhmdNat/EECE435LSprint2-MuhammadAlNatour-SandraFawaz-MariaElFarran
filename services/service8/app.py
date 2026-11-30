import json
import os
from urllib.request import Request, urlopen

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import BadRequest, HTTPException, UnsupportedMediaType

import service1.auth as auth
from service8 import database


app = Flask(__name__, static_folder=None)
ADMIN = "Security Administrator"
ANALYST = "Security Analyst"
REGULAR = "Regular Employee/User"
AUDITOR = "Auditor"
NOTIFICATION_TYPES = (
    "Incident Assignment", "Security Alert", "System Notification",
    "Threat Alert", "Vulnerability Alert",
)
SEVERITIES = ("Low", "Medium", "High", "Critical")
STATUSES = ("Unread", "Read")


def read_json():
    try:
        data = request.get_json()
    except (BadRequest, UnsupportedMediaType):
        raise auth.APIError("Request body must be valid JSON", 400) from None
    if not isinstance(data, dict) or not data:
        raise auth.APIError("Request body must be a nonempty JSON object", 400)
    if set(data) - {"user_id", "title", "message", "notification_type", "severity"}:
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


def validate_choice(value, choices, label):
    if value not in choices:
        raise auth.APIError(f"Invalid {label}", 400)
    return value


def get_accessible_notification(caller, notification_id):
    notification = database.get_notification_by_id(notification_id)
    if notification is None:
        raise database.NotificationNotFoundError()
    if (caller["role"] in (ANALYST, REGULAR)
            and notification["user_id"] != caller["user_id"]):
        raise auth.APIError("User does not have permission to perform this operation", 403)
    return notification


def success(message, data, status_code=200):
    return jsonify({"message": message, "data": data}), status_code


def write_audit_log(user_id, action, description, severity="Information"):
    token = auth.get_audit_token()
    body = json.dumps({
        "user_id": user_id,
        "action": action,
        "description": description,
        "severity": severity,
        "related_service": "Notification and Alert Management Service",
    }).encode("utf-8")
    audit_request = Request(
        os.environ.get("AUDIT_URL", "http://127.0.0.1:5005").rstrip("/") + "/logs", data=body, method="POST",
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "application/json"},
    )
    with urlopen(audit_request, timeout=5.0) as response:
        if response.status != 201:
            raise RuntimeError("The audit record could not be stored.")


@app.errorhandler(auth.APIError)
def api_error(error):
    if error.status_code in (401, 403):
        caller = getattr(g, "authenticated_user", None)
        try:
            write_audit_log(
                caller["user_id"] if caller is not None else None,
                "Unauthorized access attempts",
                f"Rejected {request.method} {request.path}.", "Warning",
            )
        except Exception:
            return api_unexpected_error(error)
    return jsonify({"status": "error", "message": error.message}), error.status_code


@app.errorhandler(database.NotificationNotFoundError)
def api_missing_notification(error):
    return api_error(auth.APIError("Notification not found", 404))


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
@app.route("/notifications", methods=["POST"])
def api_create_notification():
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN,))
    data = read_json()
    if "user_id" not in data:
        raise auth.APIError("user_id is required", 400)
    user_id = data["user_id"]
    if (isinstance(user_id, bool) or not isinstance(user_id, int)
            or not 0 < user_id <= 9223372036854775807):
        raise auth.APIError("Invalid user ID", 400)
    notification = {
        "user_id": user_id,
        "title": text_field(data, "title"),
        "message": text_field(data, "message"),
        "notification_type": validate_choice(
            text_field(data, "notification_type"), NOTIFICATION_TYPES, "notification type"
        ),
        "severity": validate_choice(text_field(data, "severity"), SEVERITIES, "severity"),
    }
    created = database.insert_notification(notification)
    write_audit_log(caller["user_id"], "Data modification operations",
                    f"Created notification {created['notification_id']} for user {user_id}.")
    return success("Notification created successfully", created, 201)


# Author: Sandra Fawaz
@app.route("/notifications/user/<user_id>", methods=["GET"])
def api_get_notifications_by_user(user_id):
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, ANALYST, REGULAR, AUDITOR))
    user_id = parse_id(user_id, "user")
    if caller["role"] in (ANALYST, REGULAR) and user_id != caller["user_id"]:
        raise auth.APIError("User does not have permission to perform this operation", 403)
    return success("Notifications retrieved successfully", database.get_notifications_by_user(user_id))


# Author: Sandra Fawaz
@app.route("/notifications/<notification_id>", methods=["GET"])
def api_get_notification_by_id(notification_id):
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, ANALYST, REGULAR, AUDITOR))
    notification_id = parse_id(notification_id, "notification")
    notification = get_accessible_notification(caller, notification_id)
    return success("Notification retrieved successfully", notification)


# Author: Sandra Fawaz
@app.route("/notifications/<notification_id>/read", methods=["PUT"])
def api_mark_notification_read(notification_id):
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, ANALYST, REGULAR))
    notification_id = parse_id(notification_id, "notification")
    get_accessible_notification(caller, notification_id)
    if request.get_data():
        raise auth.APIError("This operation does not accept a request body", 400)
    notification = database.mark_notification_read(notification_id)
    write_audit_log(caller["user_id"], "Data modification operations",
                    f"Confirmed notification {notification_id} as read.")
    return success("Notification marked as read successfully", notification)


# Author: Sandra Fawaz
@app.route("/notifications/search", methods=["GET"])
def api_search_notifications():
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN, ANALYST, AUDITOR))
    if caller["role"] == ANALYST and "user_id" in request.args:
        requested_user = parse_id(text_field(request.args, "user_id"), "user")
        if requested_user != caller["user_id"]:
            raise auth.APIError("User does not have permission to perform this operation", 403)
    allowed = {"user_id", "notification_type", "severity", "status"}
    if set(request.args) - allowed:
        raise auth.APIError("Unexpected search filters", 400)
    if any(len(request.args.getlist(field)) != 1 for field in request.args):
        raise auth.APIError("Each search filter must appear once", 400)
    filters = {field: text_field(request.args, field) for field in request.args}
    if "user_id" in filters:
        filters["user_id"] = parse_id(filters["user_id"], "user")
    if caller["role"] == ANALYST:
        filters["user_id"] = caller["user_id"]
    if "notification_type" in filters:
        validate_choice(filters["notification_type"], NOTIFICATION_TYPES, "notification type")
    if "severity" in filters:
        validate_choice(filters["severity"], SEVERITIES, "severity")
    if "status" in filters:
        validate_choice(filters["status"], STATUSES, "status")
    return success("Notifications retrieved successfully", database.search_notifications(filters))


# Author: Sandra Fawaz
@app.route("/notifications/<notification_id>", methods=["DELETE"])
def api_delete_notification(notification_id):
    caller = auth.authenticate_request()
    auth.require_roles(caller, (ADMIN,))
    notification_id = parse_id(notification_id, "notification")
    database.delete_notification(notification_id)
    write_audit_log(caller["user_id"], "Data modification operations",
                    f"Deleted notification {notification_id}.")
    return success("Notification deleted successfully", {"notification_id": notification_id})


if __name__ == "__main__":
    auth.get_signing_secret()
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5008")))
