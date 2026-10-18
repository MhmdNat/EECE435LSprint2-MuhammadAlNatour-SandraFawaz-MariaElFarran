"""Threat indicator validation, normalisation and persistence (Muhammad Al Natour)."""
from dataclasses import dataclass
from ipaddress import ip_address
import re
from database import get_db
from shared.errors import APIError

TYPES = ('IP Address', 'Domain', 'File Hash', 'Malware Signature', 'Other')
SEVERITIES = ('Low', 'Medium', 'High', 'Critical')
LIMITS = {'threat_type': None, 'threat_value': 255, 'description': 2000, 'severity': None, 'source': 120}
UPDATABLE = ('description', 'severity', 'source')
SEARCHABLE = ('threat_type', 'threat_value', 'severity', 'source')
DOMAIN = re.compile(r'^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
HASH_LENGTHS = {32: 'MD5', 40: 'SHA-1', 64: 'SHA-256'}


def normalise_value(threat_type, value):
    """Validate the value for its type and return its canonical form."""
    if threat_type == 'IP Address':
        try:
            return str(ip_address(value))
        except ValueError:
            raise APIError('threat_value must be a valid IPv4 or IPv6 address for IP Address threats') from None
    if threat_type == 'Domain':
        domain = value.lower().rstrip('.')
        if not DOMAIN.match(domain):
            raise APIError('threat_value must be a valid domain name (e.g. malicious-site.com)')
        return domain
    if threat_type == 'File Hash':
        digest = value.lower()
        if len(digest) not in HASH_LENGTHS or not re.fullmatch(r'[0-9a-f]+', digest):
            raise APIError('threat_value must be a hex MD5 (32), SHA-1 (40) or SHA-256 (64) hash')
        return digest
    return value


def text(value, name, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise APIError(f'{name} must be a non-empty string of at most {limit} characters')
    return value.strip()


def choice(value, name, choices):
    if value not in choices:
        raise APIError(f'{name} must be one of: ' + ', '.join(choices))
    return value


@dataclass(frozen=True)
class ThreatInput:
    values: dict

    @classmethod
    def parse(cls, body, partial=False):
        if not isinstance(body, dict) or not body:
            raise APIError('Request body must be a non-empty JSON object')
        allowed = UPDATABLE if partial else tuple(LIMITS)
        unknown = set(body) - set(allowed)
        if unknown:
            hint = ' (threat_type and threat_value cannot be changed)' if partial else ''
            raise APIError('Unknown or read-only fields: ' + ', '.join(sorted(unknown)) + hint)
        if not partial:
            missing = [key for key in LIMITS if key not in body]
            if missing:
                raise APIError('Missing required fields: ' + ', '.join(missing))
        data = {}
        for key, value in body.items():
            if key == 'threat_type':
                data[key] = choice(value, key, TYPES)
            elif key == 'severity':
                data[key] = choice(value, key, SEVERITIES)
            else:
                data[key] = text(value, key, LIMITS[key])
        if 'threat_value' in data:
            data['threat_value'] = normalise_value(data['threat_type'], data['threat_value'])
        return cls(data)


class ThreatRepository:
    def get(self, threat_id):
        row = get_db().execute('SELECT * FROM threats WHERE id = ?', (threat_id,)).fetchone()
        if row is None:
            raise APIError('Threat indicator not found', 404)
        return dict(row)

    def search(self, filters):
        if set(filters) - set(SEARCHABLE):
            raise APIError('Unsupported search field; use: ' + ', '.join(SEARCHABLE))
        clauses, parameters = [], []
        for key, value in filters.items():
            if not value.strip() or len(value) > 255:
                raise APIError('Search values must contain 1 to 255 characters')
            value = value.strip()
            if key in ('threat_type', 'severity'):
                choice(value, key, TYPES if key == 'threat_type' else SEVERITIES)
                clauses.append(f'{key} = ?')
            else:
                # instr gives literal substring matching; % and _ are not treated as wildcards.
                clauses.append(f'instr(lower({key}), lower(?)) > 0')
            parameters.append(value)
        sql = 'SELECT * FROM threats'
        if clauses:
            sql += ' WHERE ' + ' AND '.join(clauses)
        return [dict(row) for row in get_db().execute(sql + ' ORDER BY id', parameters)]

    def create(self, values, user_id):
        db = get_db()
        existing = db.execute('SELECT id FROM threats WHERE threat_type = ? AND threat_value = ?',
                              (values['threat_type'], values['threat_value'])).fetchone()
        if existing:
            raise APIError(f"Threat indicator already exists (id {existing['id']})", 409)
        with db:
            cursor = db.execute(
                'INSERT INTO threats(threat_type,threat_value,description,severity,source,created_by) '
                'VALUES(?,?,?,?,?,?)',
                (values['threat_type'], values['threat_value'], values['description'],
                 values['severity'], values['source'], user_id))
        return self.get(cursor.lastrowid)

    def update(self, threat_id, values):
        before = self.get(threat_id)
        # Column names come only from the UPDATABLE allowlist, never from raw input.
        assignments = ','.join(f'{key} = ?' for key in values)
        with get_db():
            get_db().execute(
                f"UPDATE threats SET {assignments}, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
                [*values.values(), threat_id])
        return before, self.get(threat_id)

    def delete(self, threat_id):
        threat = self.get(threat_id)
        with get_db():
            get_db().execute('DELETE FROM threats WHERE id = ?', (threat_id,))
        return threat
