"""Public demo endpoints (only active when DEMO_MODE=true)."""
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.config import settings
from app.deps import get_current_user

router = APIRouter(prefix="/demo", tags=["demo"])

_last_manual_replay: Optional[datetime] = None


class ReplayRequest(BaseModel):
    scenario: Optional[str] = None


def _require_demo() -> None:
    if not settings.DEMO_MODE:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo mode is off")


@router.get("/status", summary="Is this a demo instance, and what is it replaying?")
async def demo_status() -> dict:
    """Unauthenticated so the login page can offer 'Explore the demo'."""
    if not settings.DEMO_MODE:
        return {"enabled": False}
    from app.services.demo.runner import attack_rotation, state
    from app.services.demo.scenarios import load_scenarios

    now = datetime.now(timezone.utc)
    cooldown = 0
    if _last_manual_replay is not None:
        elapsed = (now - _last_manual_replay).total_seconds()
        cooldown = max(0, settings.DEMO_REPLAY_COOLDOWN_SECONDS - int(elapsed))
    scenarios = load_scenarios()
    rotation = attack_rotation()
    return {
        "enabled": True,
        "replay_interval_minutes": settings.DEMO_REPLAY_INTERVAL_MINUTES,
        "retention_hours": settings.DEMO_RETENTION_HOURS,
        "running": state.running,
        "current_step": state.current_step,
        "step_index": state.step_index,
        "step_total": state.step_total,
        "last_result": state.last_result.as_dict() if state.last_result else None,
        "next_replay_at": state.next_replay_at.isoformat() if state.next_replay_at else None,
        "replay_cooldown_seconds": cooldown,
        "scenarios": [
            {"id": s.id, "name": s.name, "description": s.description, "steps": s.step_titles,
             "attack": s.attack, "expects": s.expects}
            for s in scenarios.values() if s.id in rotation
        ],
    }


@router.post("/replay", summary="Replay an attack scenario now (rate-limited)")
async def demo_replay(
    body: ReplayRequest = ReplayRequest(),
    _username: str = Depends(get_current_user),
) -> dict:
    """
    Allowed for the read-only demo session. One replay at a time, and at most
    one every DEMO_REPLAY_COOLDOWN_SECONDS across all visitors.
    """
    global _last_manual_replay
    _require_demo()
    from app.services.demo.runner import attack_rotation, replay_now, state

    now = datetime.now(timezone.utc)
    if state.running:
        raise HTTPException(status_code=409, detail=f"'{state.running}' is already replaying")
    if _last_manual_replay is not None:
        wait = settings.DEMO_REPLAY_COOLDOWN_SECONDS - (now - _last_manual_replay).total_seconds()
        if wait > 0:
            raise HTTPException(status_code=429, detail=f"Replay available again in {int(wait) + 1}s",
                                headers={"Retry-After": str(int(wait) + 1)})
    if body.scenario and body.scenario not in attack_rotation():
        raise HTTPException(status_code=400, detail=f"Unknown scenario; choose from {attack_rotation()}")
    _last_manual_replay = now
    sid = await replay_now(body.scenario)
    return {"started": True, "scenario": sid}
