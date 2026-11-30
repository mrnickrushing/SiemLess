"""The list of app builds the server hands to the app."""
import os
from datetime import date

import pytest

from app.routers import app_release
from tests.test_accounts_db import api  # noqa: F401  (fixture)
from tests.test_roles_db import sign_in

db_only = pytest.mark.skipif(not os.environ.get("SIEMLESS_TEST_DATABASE_URL"),
                             reason="SIEMLESS_TEST_DATABASE_URL not set")


def test_the_shipped_list_is_complete_and_newest_first():
    data = app_release._releases()
    assert data["channel"] in ("testflight", "appstore")
    builds = [r["build"] for r in data["releases"]]
    assert builds and builds == sorted(set(builds), reverse=True)
    for r in data["releases"]:
        assert set(r) == {"version", "build", "date", "notes"} and isinstance(r["build"], int)
        assert date.fromisoformat(r["date"]) and r["notes"] and all(isinstance(n, str) and n for n in r["notes"])


@db_only
async def test_every_account_may_see_it_and_nobody_else(api):  # noqa: F811
    assert (await api["anon"].get("/api/v1/app/releases")).status_code == 401
    _, h = await sign_in(api, "readonly")
    r = await api["anon"].get("/api/v1/app/releases", headers=h)
    assert r.status_code == 200 and r.json()["releases"][0]["build"] >= 2
