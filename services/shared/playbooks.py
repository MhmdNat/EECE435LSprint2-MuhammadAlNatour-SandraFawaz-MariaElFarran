"""Client for Service 9 (Security Playbooks, Muhammad Al Natour), used by Service 3 (Muhammad Al Natour).

Looks up the playbooks that match an incident's category and severity, so the analyst sees which
response procedure to follow. A suggestion is only a convenience: if Service 9 is down the incident
is still returned, with an empty list.
"""
from urllib.parse import urlencode

from flask import current_app

from shared.errors import APIError
from shared.http import call


class PlaybookClient:
    def __init__(self, base_url, identity, timeout=3):
        self.base_url = base_url.rstrip('/')
        self.identity = identity
        self.timeout = timeout

    def suggest(self, category, severity):
        """Playbooks for this category and severity as [{id, name, action_count}], or [] if unavailable."""
        url = self.base_url + '/playbooks?' + urlencode({'incident_category': category, 'severity': severity})
        try:
            status, body = call('GET', url, token=self.identity.service_token(), timeout=self.timeout)
        except APIError:
            status, body = None, None
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get('data'), list):
            current_app.logger.warning('Playbook service unavailable (HTTP %s); no suggestions', status)
            return []
        return [{'id': p.get('id'), 'name': p.get('name'), 'action_count': p.get('action_count')}
                for p in body['data'] if isinstance(p, dict)]
