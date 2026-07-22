from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def vulnerable_dir() -> Path:
    return FIXTURES / "vulnerable_project"


@pytest.fixture
def clean_dir() -> Path:
    return FIXTURES / "clean_project"
