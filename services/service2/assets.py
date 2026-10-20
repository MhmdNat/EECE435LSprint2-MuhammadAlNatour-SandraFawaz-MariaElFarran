"""Asset validation and persistence (Maria El Farran)."""
from dataclasses import dataclass
from ipaddress import ip_address
import json
from flask import current_app
from auth import RELATED_SERVICE  # noqa: F401  (also puts services/ on sys.path)
from database import get_db
from shared.errors import APIError

TYPES = ('Server', 'Workstation', 'Database', 'Application', 'Network Device', 'Cloud Resource')
LEVELS = ('Low', 'Medium', 'High', 'Critical')
STATUSES = ('Active', 'Inactive', 'Under Maintenance')
FIELDS = ('asset_name', 'asset_type', 'ip_address', 'operating_system', 'department',
          'owner_id', 'location', 'criticality_level', 'status')
REQUIRED = ('asset_name', 'asset_type', 'ip_address', 'department', 'owner_id', 'criticality_level')


@dataclass(frozen=True)
class AssetInput:
    values: dict

    @classmethod
    def parse(cls, body, partial=False):
        if not isinstance(body, dict) or not body:
            raise APIError('Request body must be a non-empty JSON object')
        if set(body) - set(FIELDS):
            raise APIError('Unknown fields: ' + ', '.join(sorted(set(body) - set(FIELDS))))
        data = dict(body)
        if not partial:
            missing = [key for key in REQUIRED if key not in data]
            if missing:
                raise APIError('Missing required fields: ' + ', '.join(missing))
            data.setdefault('status', 'Active')
        for key, value in list(data.items()):
            if key == 'owner_id':
                if type(value) is not int or value < 1:
                    raise APIError('owner_id must be a positive integer')
                # Owners are Service 1 users, checked through Service 1's API.
                if current_app.config['IDENTITY'].get_user(value) is None:
                    raise APIError('Owner does not exist in Service 1')
            elif key in ('operating_system', 'location') and value is None:
                continue
            else:
                if not isinstance(value, str) or not value.strip() or len(value) > 255:
                    raise APIError(f'{key} must be a non-empty string of at most 255 characters')
                data[key] = value.strip()
        for key, choices in (('asset_type', TYPES), ('criticality_level', LEVELS), ('status', STATUSES)):
            if key in data and data[key] not in choices:
                raise APIError(f'{key} must be one of: ' + ', '.join(choices))
        if 'ip_address' in data:
            try:
                data['ip_address'] = str(ip_address(data['ip_address']))
            except ValueError:
                raise APIError('ip_address must be a valid IPv4 or IPv6 address') from None
        return cls(data)


class AssetRepository:
    def get(self, asset_id):
        row = get_db().execute('SELECT * FROM assets WHERE id = ?', (asset_id,)).fetchone()
        if row is None:
            raise APIError('Asset not found', 404)
        return dict(row)

    def search(self, filters):
        allowed = ('asset_name', 'asset_type', 'ip_address', 'department', 'criticality_level')
        if set(filters) - set(allowed):
            raise APIError('Unsupported search field')
        clauses, parameters = [], []
        for key, value in filters.items():
            if not value.strip() or len(value) > 255:
                raise APIError('Search values must contain 1 to 255 characters')
            value = value.strip()
            if key in ('asset_name', 'department'):
                # instr implements literal substring matching; SQL wildcards are not interpreted.
                clauses.append(f'instr(lower({key}), lower(?)) > 0')
            else:
                choices = TYPES if key == 'asset_type' else LEVELS if key == 'criticality_level' else None
                if choices and value not in choices:
                    raise APIError(f'Invalid {key}')
                if key == 'ip_address':
                    try:
                        value = str(ip_address(value))
                    except ValueError:
                        raise APIError('Invalid IP address in search') from None
                clauses.append(f'{key} = ?')
            parameters.append(value)
        sql = 'SELECT * FROM assets'
        if clauses:
            sql += ' WHERE ' + ' AND '.join(clauses)
        return [dict(row) for row in get_db().execute(sql + ' ORDER BY id', parameters)]

    def history(self, asset_id, user_id, action, before, after):
        get_db().execute(
            'INSERT INTO asset_history(asset_id,user_id,action,before_json,after_json) VALUES(?,?,?,?,?)',
            (asset_id, user_id, action, json.dumps(before) if before else None,
             json.dumps(after) if after else None))

    def create(self, values, user_id):
        # Column names come only from AssetInput's fixed allowlist, never arbitrary input.
        keys = list(values)
        with get_db():
            cursor = get_db().execute(
                f"INSERT INTO assets ({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})",
                [values[key] for key in keys])
            asset = self.get(cursor.lastrowid)
            self.history(asset['id'], user_id, 'CREATE', None, asset)
        return asset

    def update(self, asset_id, values, user_id):
        with get_db():
            before = self.get(asset_id)
            assignments = ','.join(f'{key} = ?' for key in values)
            get_db().execute(
                f"UPDATE assets SET {assignments}, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
                [*values.values(), asset_id])
            after = self.get(asset_id)
            self.history(asset_id, user_id, 'UPDATE', before, after)
        return after

    def delete(self, asset_id, user_id):
        with get_db():
            before = self.get(asset_id)
            get_db().execute('DELETE FROM assets WHERE id = ?', (asset_id,))
            self.history(asset_id, user_id, 'DELETE', before, None)
