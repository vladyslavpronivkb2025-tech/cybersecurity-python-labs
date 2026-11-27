import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from laba4 import api_client
from laba4.main import main

CVE_ID = "CVE-2099-10001"
SAMPLE = Path(__file__).resolve().parents[1] / "data/nvd_sample.json"


def test_local_success(monkeypatch, capsys):
    fake_fetch = Mock()
    monkeypatch.setattr(api_client, "fetch_response", fake_fetch)

    result = main(["--cve", CVE_ID, "--input", str(SAMPLE)])

    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert result == 0
    assert report["decision"] == "review"
    assert report["score"] == 9.8
    assert report["variant"] == 1
    assert captured.err == ""

    fake_fetch.assert_not_called()


def test_invalid_json(tmp_path, capsys):
    path = tmp_path / "invalid.json"
    path.write_text("{invalid", encoding="utf-8")

    result = main(["--cve", CVE_ID, "--input", str(path)])

    captured = capsys.readouterr()

    assert result == 1
    assert "Некоректний JSON" in captured.err
    assert captured.out == ""


def test_missing_file(tmp_path, capsys):
    path = tmp_path / "missing.json"

    result = main(["--cve", CVE_ID, "--input", str(path)])

    captured = capsys.readouterr()

    assert result == 1
    assert "Помилка читання файла" in captured.err
    assert captured.out == ""


def test_invalid_cve():
    with pytest.raises(SystemExit) as error:
        main(["--cve", "INVALID"])

    assert error.value.code == 2


def test_missing_cve():
    with pytest.raises(SystemExit) as error:
        main([])

    assert error.value.code == 2
