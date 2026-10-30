import json
import logging
from contextlib import closing

from laba3.database import BASE_DIR, get_connection, initialize_database

logger = logging.getLogger(__name__)
SEED_FILE = BASE_DIR / "data" / "seed.json"


def seed_database() -> None:
    """Заповнити базу початковими даними в межах однієї транзакції."""
    initialize_database()

    if not SEED_FILE.exists():
        logger.error("Файл seed.json не знайдено.")
        return

    with SEED_FILE.open("r", encoding="utf-8") as f:
        data = json.load(f)

    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM categories")
        categories_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM records")
        records_count = cursor.fetchone()[0]

        if categories_count > 0 or records_count > 0:
            print("База вже містить дані. Пропуск заповнення.")
            return

        try:
            with conn:
                for cat in data["categories"]:
                    conn.execute(
                        "INSERT INTO categories (id, name) VALUES (?, ?)",
                        (cat["id"], cat["name"]),
                    )

                for rec in data["records"]:
                    conn.execute(
                        """
                        INSERT INTO records (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            rec["code"],
                            rec["title"],
                            rec["category_id"],
                            rec["value"],
                            rec["status"],
                        ),
                    )
            print("Базу успішно заповнено тестовими даними (3 категорії, 8 записів).")
        except Exception as e:  # noqa: BLE001
            logger.error("Помилка під час заповнення бази даних: %s", e)
            print(f"Помилка заповнення. Зміни скасовано: {e}")


if __name__ == "__main__":
    seed_database()
