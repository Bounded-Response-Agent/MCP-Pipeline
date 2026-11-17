"""Local class-demo accounts and server-side browser sessions."""

import secrets
import time

from operator_console import authenticate
from response_logic import ResponseError

COOKIE = "bra_session"
ROLES = {"reporter": "Reporter", "soc_operator": "SOC operator", "ot_supervisor": "Service owner / OT supervisor"}


class Access:
    def __init__(self):
        self.sessions = {}
        self.failures = {}

    def login(self, path, identity, password):
        now = time.monotonic()
        # A common throttle prevents bypass by cycling invented account names.
        attempts = [stamp for stamp in self.failures.get("login", []) if stamp > now - 60]
        self.failures["login"] = attempts
        if len(attempts) >= 8:
            raise ResponseError("Too many failed sign-ins. Wait one minute and try again.")
        try:
            role = authenticate(path, identity, password)
        except (ResponseError, OSError, ValueError, TypeError, KeyError):
            attempts.append(now)
            raise ResponseError("Sign-in failed. Check the account and passphrase.") from None
        token = secrets.token_urlsafe(32)
        self.sessions[token] = {"identity": identity, "role": role, "last_seen": now}
        return token

    def user(self, request):
        token = request.cookies.get(COOKIE)
        session = self.sessions.get(token)
        if not session:
            return None
        now = time.monotonic()
        if now - session["last_seen"] > 1800:
            self.sessions.pop(token, None)
            return None
        session["last_seen"] = now
        return {"identity": session["identity"], "role": session["role"], "label": ROLES[session["role"]]}

    def logout(self, request):
        self.sessions.pop(request.cookies.get(COOKIE), None)
