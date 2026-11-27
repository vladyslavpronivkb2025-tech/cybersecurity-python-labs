import json
from pathlib import Path

import pytest

from laba4.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"


@pytest.fixture
def payload():
    path = Path(__file__).resolve().parents[1] / "data/nvd_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))


def get_data(payload):
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]


def get_decision(payload):
    record = extract_record(payload, CVE_ID)
    return build_report(record, CVE_ID, 1)["decision"]


@pytest.mark.parametrize(
    "score, expected",
    [
        (6.9, "other"),
        (7.0, "review"),
        (7.1, "review"),
    ],
)
def test_threshold(payload, score, expected):
    get_data(payload)["baseScore"] = score
    assert get_decision(payload) == expected


def test_wrong_vector(payload):
    get_data(payload)["attackVector"] = "LOCAL"
    assert get_decision(payload) == "other"


def test_not_found():
    assert get_decision({"vulnerabilities": []}) == "not_found"


def test_rejected(payload):
    payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    assert get_decision(payload) == "rejected"


def test_missing_score(payload):
    del payload["vulnerabilities"][0]["cve"]["metrics"]
    assert get_decision(payload) == "insufficient_data"


def test_missing_vector(payload):
    del get_data(payload)["attackVector"]
    assert get_decision(payload) == "insufficient_data"


@pytest.mark.parametrize("value", [None, 123, "INVALID"])
def test_invalid_vector(payload, value):
    get_data(payload)["attackVector"] = value

    with pytest.raises(ValueError):
        get_decision(payload)


def test_primary_priority(payload):
    scores = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]

    scores.insert(
        0,
        {
            "type": "Secondary",
            "cvssData": {
                "baseScore": 4.0,
                "attackVector": "LOCAL",
            },
        },
    )

    assert get_decision(payload) == "review"


def test_without_primary(payload):
    scores = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]

    scores[0]["type"] = "Secondary"

    scores.append(
        {
            "type": "Secondary",
            "cvssData": {
                "baseScore": 4.0,
                "attackVector": "LOCAL",
            },
        }
    )

    assert get_decision(payload) == "review"
