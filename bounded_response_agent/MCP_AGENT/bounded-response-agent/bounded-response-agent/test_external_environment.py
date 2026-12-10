"""Tests for secure configuration of the external test adapter."""

import os
import unittest
from unittest.mock import patch

from external_environment import ExternalEnvironmentError, ExternalTestEnvironment


class ExternalTestEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        environment = patch.dict(
            os.environ,
            {"BRA_EXECUTION_MODE": "external-test", "BRA_ENVIRONMENT": "test"},
            clear=True,
        )
        environment.start()
        self.addCleanup(environment.stop)

    def test_rejects_non_loopback_http_target(self) -> None:
        """Security invariant: remote actions must not use cleartext HTTP."""
        with self.assertRaises(ExternalEnvironmentError):
            ExternalTestEnvironment("http://example.test", "test-token")

    def test_requires_token_for_remote_https_target(self) -> None:
        """Security invariant: remote action targets require authentication."""
        with self.assertRaises(ExternalEnvironmentError):
            ExternalTestEnvironment("https://example.test")

    def test_accepts_remote_https_target_with_token(self) -> None:
        """A remote test target remains usable when HTTPS and a token are configured."""
        environment = ExternalTestEnvironment("https://example.test", "test-token")
        self.assertEqual(environment.base_url, "https://example.test")

    def test_accepts_loopback_http_without_token(self) -> None:
        """The local test target remains usable over loopback HTTP without a remote token."""
        environment = ExternalTestEnvironment("http://127.0.0.1:8080")
        self.assertEqual(environment.base_url, "http://127.0.0.1:8080")

    def test_rejects_credentials_embedded_in_base_url(self) -> None:
        """Security invariant: credentials must not be embedded in target URLs."""
        with self.assertRaises(ExternalEnvironmentError):
            ExternalTestEnvironment("https://user:password@example.test", "test-token")

    def test_rejects_invalid_port(self) -> None:
        """Invalid target URLs fail configuration instead of escaping as parser errors."""
        with self.assertRaises(ExternalEnvironmentError):
            ExternalTestEnvironment("https://example.test:invalid", "test-token")
