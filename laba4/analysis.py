import math

RULE = {
    "threshold": 7.0,
    "field": "attackVector",
    "expected": "NETWORK",
}


def validate(condition: bool, message: str) -> None:
    """Перевіряє відповідність даних контракту."""
    if not condition:
        raise ValueError(message)


def optional_string(data: dict, key: str) -> str | None:
    """Перевіряє необов'язкове текстове поле."""
    if key not in data:
        return None

    value = data[key]

    validate(
        isinstance(value, str) and bool(value.strip()),
        f"Некоректне поле {key}",
    )

    return value


def extract_record(payload: dict, cve_id: str) -> dict | None:
    """Повертає словник із перевіреними даними CVE."""
    validate(isinstance(payload, dict), "Некоректна відповідь")

    items = payload.get("vulnerabilities")

    validate(
        isinstance(items, list) and len(items) <= 1,
        "Некоректний список vulnerabilities",
    )

    if not items:
        return None

    validate(isinstance(items[0], dict), "Некоректний запис")

    cve = items[0].get("cve")

    validate(
        isinstance(cve, dict) and cve.get("id") == cve_id,
        "Некоректний CVE",
    )

    status = optional_string(cve, "vulnStatus")
    descriptions = cve.get("descriptions", [])

    validate(
        isinstance(descriptions, list),
        "Некоректні описи",
    )

    description = None

    for item in descriptions:
        validate(
            isinstance(item, dict)
            and isinstance(item.get("lang"), str)
            and isinstance(item.get("value"), str),
            "Некоректний опис",
        )

        if description is None and item["lang"] == "en" and item["value"].strip():
            description = item["value"]

    record = {
        "description": description,
        "vuln_status": status,
        "score": None,
        "cvss_version": None,
        "score_source": None,
        "vector": None,
        "cvss_data": {},
    }

    if status is None or status == "Rejected":
        return record

    metrics = cve.get("metrics", {})

    validate(isinstance(metrics, dict), "Некоректні metrics")

    scores = metrics.get("cvssMetricV31", [])

    validate(
        isinstance(scores, list),
        "Некоректний список CVSS",
    )

    if not scores:
        return record

    validate(
        all(isinstance(item, dict) for item in scores),
        "Некоректні елементи CVSS",
    )

    selected = next(
        (item for item in scores if item.get("type") == "Primary"),
        scores[0],
    )

    data = selected.get("cvssData")

    validate(isinstance(data, dict), "Некоректні cvssData")

    score = data.get("baseScore")

    validate(
        not isinstance(score, bool)
        and isinstance(score, (int, float))
        and 0 <= score <= 10
        and math.isfinite(score),
        "Некоректна оцінка CVSS",
    )

    version = optional_string(data, "version")

    validate(
        version is None or version == "3.1",
        "Некоректна версія CVSS",
    )

    record.update(
        {
            "score": score,
            "cvss_version": version,
            "score_source": optional_string(selected, "source"),
            "vector": optional_string(data, "vectorString"),
            "cvss_data": data.copy(),
        }
    )

    return record


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Формує звіт за правилом варіанта №1."""
    validate(
        type(variant) is int and variant == 1,
        "Підтримується варіант 1",
    )

    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE.copy(),
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
    ):
        report[key] = record[key]

    status = record["vuln_status"]

    if status == "Rejected":
        report["decision"] = "rejected"
        return report

    if status is None or record["score"] is None:
        report["decision"] = "insufficient_data"
        return report

    data = record["cvss_data"]

    if "attackVector" not in data:
        report["decision"] = "insufficient_data"
        return report

    observed = data["attackVector"]

    validate(
        observed
        in (
            "NETWORK",
            "ADJACENT_NETWORK",
            "LOCAL",
            "PHYSICAL",
        ),
        "Некоректний attackVector",
    )

    report["observed"] = observed

    if record["score"] >= 7.0 and observed == "NETWORK":
        report["decision"] = "review"
    else:
        report["decision"] = "other"

    return report
