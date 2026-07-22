from vibe_audit.checks import run_all
from vibe_audit.loader import load_project
from vibe_audit.model import Severity


def scan(path):
    return run_all(load_project(path))


def test_every_check_fires(vulnerable_dir):
    findings = scan(vulnerable_dir)
    fired = {f.check_id for f in findings}
    expected = {
        "SECRET",
        "SERVICE_ROLE",
        "RLS",
        "STORAGE",
        "WEBHOOK",
        "CORS",
        "RATE_LIMIT",
        "DEBUG",
    }
    assert expected <= fired, expected - fired


def test_service_role_key_is_critical(vulnerable_dir):
    findings = scan(vulnerable_dir)
    service = [f for f in findings if f.check_id == "SERVICE_ROLE"]
    assert service
    assert any(f.severity == Severity.CRITICAL for f in service)
    assert any("supabaseClient.ts" in f.file for f in service)


def test_stripe_live_key_detected(vulnerable_dir):
    findings = scan(vulnerable_dir)
    secrets = [f for f in findings if f.check_id == "SECRET"]
    assert any("Stripe live secret key" == f.title for f in secrets)
    assert all(f.severity <= Severity.CRITICAL for f in secrets)


def test_rls_missing_on_profiles(vulnerable_dir):
    findings = scan(vulnerable_dir)
    rls = [f for f in findings if f.check_id == "RLS"]
    assert any("profiles" in f.title for f in rls)
    assert any("Permissive" in f.title for f in rls)


def test_public_bucket_flagged(vulnerable_dir):
    findings = scan(vulnerable_dir)
    storage = [f for f in findings if f.check_id == "STORAGE"]
    titles = {f.title for f in storage}
    assert "Storage bucket created as public" in titles
    assert "Bucket policy allows access from any principal" in titles


def test_webhook_without_verification(vulnerable_dir):
    findings = scan(vulnerable_dir)
    webhook = [f for f in findings if f.check_id == "WEBHOOK"]
    assert webhook
    assert all(f.severity == Severity.HIGH for f in webhook)


def test_findings_sorted_by_severity(vulnerable_dir):
    findings = scan(vulnerable_dir)
    severities = [f.severity for f in findings]
    assert severities == sorted(severities, reverse=True)


def test_critical_findings_present(vulnerable_dir):
    findings = scan(vulnerable_dir)
    assert any(f.severity == Severity.CRITICAL for f in findings)
