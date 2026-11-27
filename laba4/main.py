import argparse
import json
import re
import sys
from pathlib import Path

import requests

from laba4 import analysis, api_client
from shared.student import VARIANT_NUMBER


def load_response(path: str) -> dict:
    """Завантажує локальний JSON-файл."""
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def main(argv: list[str] | None = None) -> int:
    """Запускає програму та повертає код завершення."""
    parser = argparse.ArgumentParser(description="NVD CVE Analyzer")

    parser.add_argument("--cve", required=True)
    parser.add_argument("--input")

    args = parser.parse_args(argv)

    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", args.cve):
        parser.error("Некоректний формат CVE")

    if type(VARIANT_NUMBER) is not int or not 1 <= VARIANT_NUMBER <= 15:
        parser.error("Некоректний номер варіанта")

    try:
        if args.input:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)

        record = analysis.extract_record(payload, args.cve)

        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)

        print(json.dumps(report, ensure_ascii=False, indent=4))

        return 0

    except requests.exceptions.Timeout:
        print("Перевищено час очікування", file=sys.stderr)

    except requests.exceptions.ConnectionError:
        print("Помилка з'єднання", file=sys.stderr)

    except requests.exceptions.HTTPError as error:
        status = (
            error.response.status_code if error.response is not None else "невідомий"
        )
        print(f"HTTP-помилка: {status}", file=sys.stderr)

    except (json.JSONDecodeError, requests.exceptions.JSONDecodeError):
        print("Некоректний JSON", file=sys.stderr)

    except requests.exceptions.RequestException:
        print("Помилка HTTP-запиту", file=sys.stderr)

    except OSError:
        print("Помилка читання файла", file=sys.stderr)

    except UnicodeError:
        print("Помилка кодування файла", file=sys.stderr)

    except ValueError as error:
        print(str(error), file=sys.stderr)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
