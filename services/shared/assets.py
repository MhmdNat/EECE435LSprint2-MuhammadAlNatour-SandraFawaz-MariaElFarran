"""Client for Service 2 (Asset Management, Maria El Farran) (Muhammad Al Natour).

Used to confirm an incident's affected asset exists before it is stored. Service 2 accepts Service 1
tokens, so the request carries the Service 1 service-account token.
"""
from shared.errors import APIError
from shared.http import call


class AssetClient:
    def __init__(self, base_url, identity, timeout=5):
        self.base_url = base_url.rstrip('/')
        self.identity = identity
        self.timeout = timeout

    def exists(self, asset_id):
        """True if Service 2 has the asset, False if it does not; 503 if it cannot be checked."""
        status, _ = call('GET', f'{self.base_url}/assets/{asset_id}', token=self.identity.service_token(),
                         timeout=self.timeout)
        if status == 200:
            return True
        if status == 404:
            return False
        raise APIError('Asset service could not verify the affected asset', 503)
