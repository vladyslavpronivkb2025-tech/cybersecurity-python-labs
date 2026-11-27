import os

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def build_headers() -> dict:
    """Формує заголовки HTTP-запиту."""
    headers = {"Accept": "application/json"}

    api_key = os.getenv("NVD_API_KEY", "").strip()

    if api_key:
        headers["apiKey"] = api_key

    return headers


def fetch_response(cve_id: str) -> dict:
    """Отримує інформацію про CVE з NVD API."""
    response = requests.get(
        NVD_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=(3.05, 10),
        allow_redirects=False,
    )

    response.raise_for_status()

    if response.status_code != 200:
        raise ValueError("Неочікуваний HTTP-статус")

    return response.json()
