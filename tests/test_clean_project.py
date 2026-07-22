from vibe_audit.checks import run_all
from vibe_audit.loader import load_project


def test_clean_project_has_no_findings(clean_dir):
    findings = run_all(load_project(clean_dir))
    assert findings == [], [f.to_dict() for f in findings]


def test_clean_project_files_are_scanned(clean_dir):
    project = load_project(clean_dir)
    assert len(project.files) >= 4
