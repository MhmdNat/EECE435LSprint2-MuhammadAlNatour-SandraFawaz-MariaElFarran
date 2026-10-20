"""Service 7 authentication and audit (Maria El Farran).

Callers send a Service 1 JWT. The team's shared client (services/shared, Muhammad Al Natour) checks
the signature, then asks Service 1 (GET /users/{username}) whether the account still exists, is
Active and has the claimed role. Audit events go to Service 5 (POST /logs) through the local
audit_outbox table, so nothing is lost while Service 5 is down.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from shared.auth import configure, log_event, roles_allowed  # noqa: E402,F401

RELATED_SERVICE = 'Vulnerability Management Service'
