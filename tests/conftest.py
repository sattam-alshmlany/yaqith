import os
from pathlib import Path

import pytest

from yaqith.store import Store

POSTGRES = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture(params=["sqlite", "postgres"])
def store(request):
    """Every test that uses the database runs on both of them."""
    if request.param == "sqlite":
        with Store(path=":memory:") as s:
            yield s
        return
    if not POSTGRES:
        pytest.skip("TEST_DATABASE_URL is not set")
    import psycopg

    with psycopg.connect(POSTGRES, autocommit=True) as admin:
        admin.execute("DROP SCHEMA IF EXISTS yaqith CASCADE")
        admin.execute(Path("database/setup.sql").read_text())
        admin.execute("ALTER ROLE yaqith_writer PASSWORD 'test'")
        admin.execute("CREATE TABLE IF NOT EXISTS public.private_things (x int)")
    # As yaqith_writer, not as the owner, so missing permissions show up here.
    url = psycopg.conninfo.make_conninfo(POSTGRES, user="yaqith_writer", password="test")
    with Store(url) as s:
        yield s
