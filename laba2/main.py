"""Точка входу для Лабораторної роботи №2 (команди demo та analyze)."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from laba2.task1 import Admin, AuditLog, User, UserAccount
from laba2.task2 import analyze_access_log

LOGGER = logging.getLogger(__name__)


def run_demo() -> None:
    """Демонстраційний сценарій для Завдання 1 (ООП)."""
    print("=== Демонстрація Завдання 1: ООП та безпека облікових записів ===\n")

    audit_log = AuditLog()
    user = User(
        username="vladyslav_student",
        email="vladyslav.student@lpnu.ua",
        password="StrongPassword!2026",
    )
    account = UserAccount(user=user, audit_log=audit_log)
    print(f"Створено користувача: {account['user']}")

    # 1. Невдалий вхід
    print("\n1. Спроба входу з неправильним паролем:")
    success = account.login("vladyslav_student", "WrongPass123", "192.168.1.15")
    print(
        f"Результат входу: {success} | Автентифікований: {account.is_authenticated()}"
    )

    # 2. Успішний вхід
    print("\n2. Спроба входу з правильним паролем:")
    success = account.login("vladyslav_student", "StrongPassword!2026", "192.168.1.15")
    print(
        f"Результат входу: {success} | Автентифікований: {account.is_authenticated()}"
    )
    print(f"Поточна сесія: {account['session']}")

    # 3. Зміна email із валідацією
    print("\n3. Перевірка валідації email:")
    user.email = "vladyslav.new@security.org"
    print(f"Email успішно змінено на: {user.email}")
    try:
        user.email = "123_invalid_email@domain"
    except ValueError as err:
        print(f"Перехоплено очікувану помилку валідації: {err}")

    # 4. Права адміністратора
    print("\n4. Демонстрація класу Admin (наслідування):")
    admin = Admin(
        username="vladyslav_admin",
        email="admin.vladyslav@lpnu.ua",
        password="AdminSecretPassword!1",
        permissions=["read_logs", "ban_ip"],
    )
    admin.grant_permission("manage_users")
    admin.revoke_permission("ban_ip")
    print(admin)
    print(f"Чи має право 'manage_users'? {admin.has_permission('manage_users')}")
    print(f"Чи має право 'ban_ip'? {admin.has_permission('ban_ip')}")

    # 5. Завершення сеансу за таймаутом
    print("\n5. Симуляція завершення сеансу за таймаутом (>900 сек):")
    if account.session is not None:
        account.session.last_activity = datetime.now(timezone.utc) - timedelta(
            seconds=950
        )
    print(f"Автентифікований після простою: {account.is_authenticated()}")

    # 6. Вихід із системи та журнал аудиту
    print("\n6. Вихід із системи (logout) та перевірка AuditLog:")
    account.logout()
    audit_log.show_all()


def parse_cli_datetime(value: str | None) -> datetime | None:
    """Допоміжна функція для розбору аргументів часу з командного рядка."""
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m laba2.main",
        description="Лабораторна робота №2: ООП та аналізатор журналів веб-сервера (Варіант 1).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("demo", help="Запустити демонстрацію Завдання 1 (ООП)")

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Запустити аналізатор access.log (Завдання 2, Варіант 1)",
    )
    analyze_parser.add_argument(
        "--log-file",
        type=Path,
        default=Path("laba2/data/data_v01/access.log"),
        help="Шлях до вхідного файлу журналу",
    )
    analyze_parser.add_argument(
        "--output",
        type=Path,
        default=Path("laba2/data/web_analysis_report.json"),
        help="Шлях до вихідного файлу звіту",
    )
    analyze_parser.add_argument(
        "--min-status",
        type=int,
        default=400,
        help="Мінімальний HTTP статус-код для підрахунку помилок",
    )
    analyze_parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="Кількість топ IP-адрес із помилками",
    )
    analyze_parser.add_argument(
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Формат звіту: json або csv",
    )
    analyze_parser.add_argument(
        "--start-time",
        type=str,
        default=None,
        help="Початок часового інтервалу 'YYYY-MM-DD HH:MM:SS'",
    )
    analyze_parser.add_argument(
        "--end-time",
        type=str,
        default=None,
        help="Кінець часового інтервалу 'YYYY-MM-DD HH:MM:SS'",
    )

    return parser


def main() -> int:
    """Головна функція запуску CLI."""
    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "demo":
        run_demo()
        return 0

    if args.command == "analyze":
        try:
            start_dt = parse_cli_datetime(args.start_time)
            end_dt = parse_cli_datetime(args.end_time)
            analyze_access_log(
                log_file=args.log_file,
                output_file=args.output,
                min_status=args.min_status,
                top_n=args.top,
                report_format=args.format,
                start_time=start_dt,
                end_time=end_dt,
            )
            return 0
        except (FileNotFoundError, ValueError) as exc:
            LOGGER.error("Помилка виконання: %s", exc)
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
