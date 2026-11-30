import pytest

from app.services import alerting


@pytest.mark.asyncio
async def test_notification_failure_is_returned_to_outbox_for_retry(monkeypatch):
    service = alerting.AlertService()
    monkeypatch.setattr(alerting.settings, "ALERT_EMAIL", "soc@example.test")
    monkeypatch.setattr(alerting.settings, "SMTP_HOST", "smtp.example.test")
    monkeypatch.setattr(alerting.settings, "SLACK_WEBHOOK_URL", "")
    monkeypatch.setattr(alerting.settings, "ALERT_WEBHOOK_URL", "")

    async def fail(*_args, **_kwargs):
        raise TimeoutError("upstream timed out")

    monkeypatch.setattr(service, "send_email", fail)
    with pytest.raises(alerting.AlertNotificationError, match="email: TimeoutError"):
        await service.send_alert(type("AlertStub", (), {"id": "alert-1"})())


@pytest.mark.asyncio
async def test_retry_does_not_resend_to_channels_that_already_succeeded(monkeypatch):
    service = alerting.AlertService()
    monkeypatch.setattr(alerting.settings, "ALERT_EMAIL", "")
    monkeypatch.setattr(alerting.settings, "SLACK_WEBHOOK_URL", "https://slack.example.test")
    monkeypatch.setattr(alerting.settings, "ALERT_WEBHOOK_URL", "https://hook.example.test")
    sent = []

    async def ok(*_args, **_kwargs):
        sent.append("slack")

    async def fail(*_args, **_kwargs):
        raise TimeoutError("down")

    monkeypatch.setattr(service, "send_slack", ok)
    monkeypatch.setattr(service, "send_webhook", fail)
    alert = type("AlertStub", (), {"id": "alert-1"})()
    with pytest.raises(alerting.AlertNotificationError) as err:
        await service.send_alert(alert)
    assert err.value.delivered == ["slack"]
    with pytest.raises(alerting.AlertNotificationError):
        await service.send_alert(alert, skip=err.value.delivered)
    assert sent == ["slack"]
