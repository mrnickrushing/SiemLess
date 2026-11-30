"""Which builds of the iOS app exist, so that the app can say when it is out of date (docs/ios-updates.md).

The list ships with the server. The app asks its own server, so checking for a new build contacts nobody else."""
import json
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Depends

from app.deps import get_current_user

router = APIRouter(prefix="/app", tags=["app"], dependencies=[Depends(get_current_user)])
FILE = Path(__file__).resolve().parent.parent / "ios_release.json"


@lru_cache
def _releases() -> dict:
    data = json.loads(FILE.read_text(encoding="utf-8"))
    return {"channel": data["channel"], "releases": sorted(data["releases"], key=lambda r: r["build"], reverse=True)}


@router.get("/releases", summary="Published builds of the iOS app, newest first")
async def app_releases() -> dict:
    return _releases()
