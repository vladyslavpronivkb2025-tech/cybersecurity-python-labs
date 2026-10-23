from __future__ import annotations

import csv
import json
import logging
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

LOGGER = logging.getLogger(__name__)

LOG_PATTERN = re.compile(
    r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+"
    r"\[(?P<datetime>[^\]]+)\]\s+"
    r'"(?P<request>(?P<method>[A-Z]+)\s+(?P<uri>\S+?)(?:\s+HTTP/[0-9.]+)?)"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\d+|-)"
)

ATTACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "SQLi": re.compile(
        r"(?:UNION\s+SELECT|SELECT\s+.*\s+FROM|OR\s+1=1|'--|--\s|;\s*DROP\s+TABLE)",
        re.IGNORECASE,
    ),
    "Directory Traversal": re.compile(
        r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|c:\\windows)",
        re.IGNORECASE,
    ),
    "XSS": re.compile(
        r"(?:<script[^>]*>|javascript:|onerror\s*=|onload\s*=|alert\s*\()",
        re.IGNORECASE,
    ),
}


@dataclass
class LogEntry:
    """Представлення одного розібраного рядка журналу access.log."""

    ip: str
    timestamp: datetime
    method: str
    uri: str
    raw_request: str
    status: int
    size: int


@dataclass
class AttackAlert:
    """Інформація про виявлену спробу атаки."""

    attack_type: str
    ip: str
    request: str
    timestamp: str


def parse_log_datetime(dt_str: str) -> datetime:
    """Парсить дату й час із формату access.log або ISO."""
    clean_str = dt_str.split()[0]
    for fmt in ("%d/%b/%Y:%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(clean_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"Невідомий формат дати: {dt_str}")


def parse_log_line(line: str) -> LogEntry | None:
    """Розбирає один рядок access.log за допомогою регулярного виразу."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    ip = match.group("ip")
    dt = parse_log_datetime(match.group("datetime"))
    method = match.group("method")
    uri = match.group("uri")
    raw_request = re.sub(r"\s+HTTP/[0-9.]+$", "", match.group("request"))
    status = int(match.group("status"))
    size_raw = match.group("size")
    size = int(size_raw) if size_raw.isdigit() else 0

    return LogEntry(
        ip=ip,
        timestamp=dt,
        method=method,
        uri=uri,
        raw_request=raw_request,
        status=status,
        size=size,
    )


def detect_attacks(entry: LogEntry) -> list[AttackAlert]:
    """Перевіряє запит на наявність сигнатур SQLi, Directory Traversal та XSS."""
    alerts: list[AttackAlert] = []
    target = f"{entry.method} {entry.uri} {entry.raw_request}"
    for attack_type, pattern in ATTACK_PATTERNS.items():
        if pattern.search(target):
            alerts.append(
                AttackAlert(
                    attack_type=attack_type,
                    ip=entry.ip,
                    request=entry.raw_request,
                    timestamp=entry.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                )
            )
    return alerts


def analyze_access_log(
    log_file: Path,
    output_file: Path,
    min_status: int = 400,
    top_n: int = 5,
    report_format: str = "json",
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> None:
    """Головна функція аналізу журналу веб-сервера та збереження звіту."""
    LOGGER.info("Loading access log from %s...", log_file)

    if not log_file.exists() or not log_file.is_file():
        LOGGER.error("Log file not found: %s", log_file)
        raise FileNotFoundError(f"Файл логів не знайдено: {log_file}")

    entries: list[LogEntry] = []
    error_ip_counter: Counter[str] = Counter()
    ip_status_breakdown: dict[str, Counter[int]] = defaultdict(Counter)
    detected_alerts: list[AttackAlert] = []

    try:
        with log_file.open("r", encoding="utf-8", errors="replace") as f:
            for line_num, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                try:
                    entry = parse_log_line(line)
                except ValueError as err:
                    LOGGER.warning("Line #%d date parse error: %s", line_num, err)
                    continue

                if entry is None:
                    LOGGER.debug("Skipping malformed line #%d", line_num)
                    continue

                if start_time and entry.timestamp < start_time:
                    continue
                if end_time and entry.timestamp > end_time:
                    continue

                entries.append(entry)

                if entry.status >= min_status:
                    error_ip_counter[entry.ip] += 1
                    ip_status_breakdown[entry.ip][entry.status] += 1

                detected_alerts.extend(detect_attacks(entry))
    except OSError as err:
        LOGGER.error("Failed to read log file %s: %s", log_file, err)
        raise

    if entries:
        min_dt = min(e.timestamp for e in entries).strftime("%Y-%m-%d %H:%M:%S")
        max_dt = max(e.timestamp for e in entries).strftime("%Y-%m-%d %H:%M:%S")
        LOGGER.info(
            "Processed %d log entries from %s to %s.",
            len(entries),
            min_dt,
            max_dt,
        )
    else:
        LOGGER.info("Processed 0 log entries.")

    print(f"\n=== Top-{top_n} IP Addresses with Error Statuses (4xx/5xx) ===")
    top_ips = error_ip_counter.most_common(top_n)
    if not top_ips:
        print("No error statuses detected.")
    else:
        for ip, total_errors in top_ips:
            breakdown = ", ".join(
                f"{code}: {count}"
                for code, count in sorted(ip_status_breakdown[ip].items())
            )
            print(f"{ip:<15} {total_errors} errors ({breakdown})")

    print("\n=== Detected Attack Signatures ===")
    if not detected_alerts:
        print("No attack signatures detected.")
    else:
        for alert in detected_alerts:
            print(
                f"[ALERT] Potential {alert.attack_type} attack from {alert.ip}: "
                f'"{alert.request}"'
            )

    fmt = report_format.lower()
    try:
        output_file.parent.mkdir(parents=True, exist_ok=True)

        if fmt == "json":
            report_data = {
                "total_entries": len(entries),
                "min_status_filter": min_status,
                "top_error_ips": [
                    {
                        "ip": ip,
                        "total_errors": total,
                        "status_breakdown": dict(ip_status_breakdown[ip]),
                    }
                    for ip, total in top_ips
                ],
                "detected_attacks": [asdict(a) for a in detected_alerts],
            }
            with output_file.open("w", encoding="utf-8") as out_f:
                json.dump(report_data, out_f, indent=4, ensure_ascii=False)
        elif fmt == "csv":
            with output_file.open("w", encoding="utf-8", newline="") as out_f:
                writer = csv.writer(out_f)
                writer.writerow(["Category", "IP", "Details", "Timestamp"])
                for ip, total in top_ips:
                    breakdown = "; ".join(
                        f"{code}:{cnt}"
                        for code, cnt in sorted(ip_status_breakdown[ip].items())
                    )
                    writer.writerow(
                        ["TopErrorIP", ip, f"total={total} ({breakdown})", ""]
                    )
                for alert in detected_alerts:
                    writer.writerow(
                        [
                            f"Attack:{alert.attack_type}",
                            alert.ip,
                            alert.request,
                            alert.timestamp,
                        ]
                    )
        else:
            raise ValueError(f"Непідтримуваний формат звіту: {report_format}")
    except OSError as err:
        LOGGER.error("Failed to write report to %s: %s", output_file, err)
        raise

    print()
    LOGGER.info("Analysis report saved to %s", output_file)
