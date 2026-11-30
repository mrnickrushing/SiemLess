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


def _hostile():
    from types import SimpleNamespace
    from datetime import datetime, timezone
    return SimpleNamespace(id="a", title="New device: <a href=x>hi</a>\r\nBcc: v@example.test", description="<!channel> <b>", severity="low",
                           status="open", created_at=datetime.now(timezone.utc), source_ips=["<i>"], affected_users=["<u>"],
                           event_ids=[], mitre_tactic=None, mitre_technique=None)


def test_names_from_the_network_are_not_markup_in_mails():
    service = alerting.AlertService()
    page = service._format_email_html(alerting._format_alert_dict(_hostile()))
    assert "&lt;a href=x&gt;" in page
    for tag in ("<a ", "<i>", "<u>", "<!channel>", "<b>"):
        assert tag not in page


@pytest.mark.asyncio
async def test_a_title_cannot_add_mail_headers(monkeypatch):
    sent = []

    class SMTP:
        def __init__(self, *_): pass
        def __enter__(self): return self
        def __exit__(self, *_): pass
        def sendmail(self, _from, _to, text): sent.append(text)

    service = alerting.AlertService()
    for k, v in (("ALERT_EMAIL", "soc@example.test"), ("SMTP_HOST", "s"), ("SMTP_TLS", False), ("SMTP_USER", "")):
        monkeypatch.setattr(alerting.settings, k, v)
    monkeypatch.setattr(alerting.smtplib, "SMTP", SMTP)
    await service.send_email(_hostile())
    from email import message_from_string
    m = message_from_string(sent[0])
    assert m["Bcc"] is None and "Bcc: v@example.test" in m["Subject"]


@pytest.mark.asyncio
async def test_names_from_the_network_are_not_links_or_mentions_in_slack(monkeypatch):
    posted = []

    class Http:
        async def post(self, _url, json):
            posted.append(json)
            return type("R", (), {"raise_for_status": lambda self: None})()

    service = alerting.AlertService()
    monkeypatch.setattr(alerting.settings, "SLACK_WEBHOOK_URL", "https://slack.example.test")
    monkeypatch.setattr(type(service), "http", property(lambda self: Http()))
    await service.send_slack(_hostile())
    assert "<" not in str(posted[0])
