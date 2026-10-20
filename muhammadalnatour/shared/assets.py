"""Client for Service 2 (Asset Management, Maria El Farran) (Muhammad Al Natour).

Used to confirm an incident's affected asset exists before it is stored. Service 2 currently accepts
only tokens from its own local login, so when ASSET_USERNAME/ASSET_PASSWORD are set the client logs in
there; without them it sends the Service 1 service-account token (for when Service 2 accepts it).
"""
import time

from shared.errors import APIError
from shared.http import call


class AssetClient:
    def __init__(self, base_url, identity, username=None, password=None, timeout=5):
        self.base_url = base_url.rstrip('/')
        self.identity = identity
        self.credentials = {'username': username, 'password': password} if username else None
        self.timeout = timeout
        self._token, self._token_expiry = None, 0

    def _local_token(self):
        if self._token and time.time() < self._token_expiry - 60:
            return self._token
        status, body = call('POST', self.base_url + '/dev/login', body=self.credentials, timeout=self.timeout)
        if status != 200:
            raise APIError('Asset service rejected the configured credentials (ASSET_USERNAME/ASSET_PASSWORD)', 503)
        self._token = body['data']['access_token']
        self._token_expiry = time.time() + body['data'].get('expires_in', 3600)
        return self._token

    def _token_for_request(self):
        return self._local_token() if self.credentials else self.identity.service_token()

    def exists(self, asset_id):
        """True if Service 2 has the asset, False if it does not; 503 if it cannot be checked."""
        url = f'{self.base_url}/assets/{asset_id}'
        status, _ = call('GET', url, token=self._token_for_request(), timeout=self.timeout)
        if status == 401 and self.credentials:  # cached local token expired or Service 2 restarted
            self._token = None
            status, _ = call('GET', url, token=self._token_for_request(), timeout=self.timeout)
        if status == 200:
            return True
        if status == 404:
            return False
        raise APIError('Asset service could not verify the affected asset', 503)
