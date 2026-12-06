"""
app/tests/conftest.py

Provides a synthetic authenticated user override for legacy scan/AI API tests
while leaving auth tests (test_auth.py) completely un-overridden to verify real
401 enforcement and JWT/OAuth behavior.
"""

from fastapi import Depends
import pytest
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.main import app
from app.models.db import UserModel
from app.services.auth.auth_service import require_current_user


@pytest.fixture(autouse=True)
def _bypass_auth_for_non_auth_suites(request):
    if "test_auth" in request.node.nodeid:
        yield
        return

    def _get_or_create_test_user(db: Session = Depends(get_db)) -> UserModel:
        user = (
            db.query(UserModel)
            .filter(UserModel.email == "pytest-runner@roottrace.local")
            .first()
        )
        if not user:
            user = UserModel(
                email="pytest-runner@roottrace.local",
                full_name="Pytest Runner",
                auth_provider="local",
                is_active=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
        return user

    previous_override = app.dependency_overrides.get(require_current_user)
    app.dependency_overrides[require_current_user] = _get_or_create_test_user
    try:
        yield
    finally:
        if previous_override is not None:
            app.dependency_overrides[require_current_user] = previous_override
        else:
            app.dependency_overrides.pop(require_current_user, None)
