import json

from vibe_audit.cli import main


def test_scan_vulnerable_exits_nonzero(vulnerable_dir, capsys):
    code = main(["scan", str(vulnerable_dir)])
    assert code == 1


def test_scan_clean_exits_zero(clean_dir, capsys):
    code = main(["scan", str(clean_dir)])
    assert code == 0


def test_json_output_is_valid(vulnerable_dir, capsys):
    code = main(["scan", str(vulnerable_dir), "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["tool"] == "vibe-audit"
    assert payload["files_scanned"] > 0
    assert payload["summary"]["CRITICAL"] >= 1
    assert code == 1


def test_fail_on_threshold_changes_exit(clean_dir, vulnerable_dir):
    assert main(["scan", str(vulnerable_dir), "--json", "--fail-on", "critical"]) == 1
    assert main(["scan", str(vulnerable_dir), "--json", "--fail-on", "info"]) == 1
    assert main(["scan", str(clean_dir), "--json", "--fail-on", "info"]) == 0


def test_missing_directory_exits_two(tmp_path):
    missing = tmp_path / "nope"
    assert main(["scan", str(missing)]) == 2
