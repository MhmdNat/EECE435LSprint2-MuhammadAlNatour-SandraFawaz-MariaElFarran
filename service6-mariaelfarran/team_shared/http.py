"""Minimal JSON-over-HTTP helper for service-to-service calls (Muhammad Al Natour)."""
import json
from urllib import error, request

from team_shared.errors import APIError


def call(method, url, token=None, body=None, timeout=5):
    """Return (status_code, parsed_json). Raises 503 if the other service cannot be reached."""
    headers = {'Accept': 'application/json'}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    if token:
        headers['Authorization'] = 'Bearer ' + token
    try:
        with request.urlopen(request.Request(url, data=data, headers=headers, method=method),
                             timeout=timeout) as response:
            return response.status, json.loads(response.read() or b'{}')
    except error.HTTPError as response:
        try:
            return response.code, json.loads(response.read() or b'{}')
        except ValueError:
            return response.code, {}
    except (error.URLError, TimeoutError, ConnectionError, ValueError):
        raise APIError('A dependent service is unavailable; try again later', 503) from None
