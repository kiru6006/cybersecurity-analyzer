import os
from pathlib import Path

import pytest

SUITE_DB_PATH = Path("/tmp/test_cybersentinel_suite.db")
os.environ["CS_DATABASE_URL"] = f"sqlite:///{SUITE_DB_PATH}"

from app.core.db import Base, SessionLocal, engine  # noqa: E402
from app.core.hardening import rate_limiter  # noqa: E402
from app.main import app  # noqa: E402,F401
from app.seed import seed_demo_data  # noqa: E402


@pytest.fixture(autouse=True)
def reset_db():
    rate_limiter.reset()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_demo_data(db)
    yield


def pytest_sessionfinish(session, exitstatus):
    engine.dispose()
    if SUITE_DB_PATH.exists():
        SUITE_DB_PATH.unlink()
