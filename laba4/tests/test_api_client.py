from unittest.mock import Mock

import pytest
import requests

from laba4 import api_client


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key  ")

    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key",
    }


def test_fetch_success(monkeypatch):
    payload = {"vulnerabilities": []}

    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload

    fake_get = Mock(return_value=response)

    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload

    fake_get.assert_called_once_with(
        api_client.NVD_URL,
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )

    response.raise_for_status.assert_called_once_with()


def test_timeout(monkeypatch):
    fake_get = Mock(side_effect=requests.exceptions.Timeout)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(requests.exceptions.Timeout):
        api_client.fetch_response("CVE-2099-10001")


def test_connection_error(monkeypatch):
    fake_get = Mock(side_effect=requests.exceptions.ConnectionError)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(requests.exceptions.ConnectionError):
        api_client.fetch_response("CVE-2099-10001")


def test_http_error(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 404

    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        response=response
    )

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response("CVE-2099-10001")


def test_unexpected_status(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 302

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(ValueError):
        api_client.fetch_response("CVE-2099-10001")


def test_invalid_json(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 200

    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")
