"""
app/tests/conftest.py

Provides a synthetic authenticated user override for legacy scan/AI API tests
while leaving auth tests (test_auth.py) completely un-overridden to verify real
401 enforcement and JWT/OAuth behavior.
"""

from datetime import datetime
import pytest

from app.main import app
from app.models.db import UserModel
from app.services.auth.auth_service import require_current_user


@pytest.fixture(autouse=True)
def _bypass_auth_for_non_auth_suites(request):
    if "test_auth" in request.node.nodeid:
        yield
        return

    synthetic_user = UserModel(
        id=999,
        email="pytest-runner@roottrace.local",
        full_name="Pytest Runner",
        auth_provider="local",
        is_active=True,
        created_at=datetime.utcnow(),
    )

    previous_override = app.dependency_overrides.get(require_current_user)
    app.dependency_overrides[require_current_user] = lambda: synthetic_user
    try:
        yield
    finally:
        if previous_override is not None:
            app.dependency_overrides[require_current_user] = previous_override
        else:
            app.dependency_overrides.pop(require_current_user, None)
