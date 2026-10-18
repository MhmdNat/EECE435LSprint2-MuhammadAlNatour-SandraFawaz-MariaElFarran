"""Shared API error type; rendered as {"status": "error", "message": ...} (Muhammad Al Natour)."""


class APIError(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code
