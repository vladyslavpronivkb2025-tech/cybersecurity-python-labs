import sqlite3
from contextlib import closing
from typing import Any

from laba3.database import get_connection


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    pass


def get_all_categories() -> list[dict[str, Any]]:
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [dict(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    with closing(get_connection()) as conn:
        try:
            with conn:
                cursor = conn.execute( 
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
                cat_id = cursor.lastrowid
        except sqlite3.IntegrityError as e:
            raise ConflictError("Категорія з такою назвою вже існує.") from e
        return {"id": cat_id, "name": name}


def delete_category(category_id: int) -> None:
    with closing(get_connection()) as conn:
        cursor = conn.execute("SELECT id FROM categories WHERE id = ?", (category_id,))
        if not cursor.fetchone():
            raise NotFoundError("Категорію не знайдено.")
        try:
            with conn:
                conn.execute("DELETE FROM categories WHERE id = ?", (category_id,))
        except sqlite3.IntegrityError as e:
            raise ConflictError(
                "Неможливо видалити категорію, що містить пов'язані записи."
            ) from e


def get_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    query = """
        SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name AS category_name
        FROM records r
        JOIN categories c ON r.category_id = c.id
    """
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)

    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)

    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)

    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_record_by_id(record_id: int) -> dict[str, Any]:
    query = """
        SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name AS category_name
        FROM records r
        JOIN categories c ON r.category_id = c.id
        WHERE r.id = ?
    """
    with closing(get_connection()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(query, (record_id,)).fetchone()
        if not row:
            raise NotFoundError("Запис не знайдено.")
        return dict(row)


def create_record(
    code: str, title: str, category_id: int, value: float, status: str
) -> dict[str, Any]:
    with closing(get_connection()) as conn:
        cat_check = conn.execute(
            "SELECT name FROM categories WHERE id = ?", (category_id,)
        ).fetchone()
        if not cat_check:
            raise NotFoundError("Вказану категорію не знайдено.")
        category_name = cat_check[0]

        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (code, title, category_id, value, status),
                )
                rec_id = cursor.lastrowid
        except sqlite3.IntegrityError as e:
            raise ConflictError("Запис із таким кодом уже існує.") from e

        return {
            "id": rec_id,
            "code": code,
            "title": title,
            "category_id": category_id,
            "value": value,
            "status": status,
            "category_name": category_name,
        }


def update_record(
    record_id: int, code: str, title: str, category_id: int, value: float, status: str
) -> dict[str, Any]:
    with closing(get_connection()) as conn:
        rec_check = conn.execute(
            "SELECT id FROM records WHERE id = ?", (record_id,)
        ).fetchone()
        if not rec_check:
            raise NotFoundError("Запис для оновлення не знайдено.")

        cat_check = conn.execute(
            "SELECT name FROM categories WHERE id = ?", (category_id,)
        ).fetchone()
        if not cat_check:
            raise NotFoundError("Вказану категорію не знайдено.")
        category_name = cat_check[0]

        try:
            with conn:
                conn.execute(
                    """
                    UPDATE records
                    SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                    WHERE id = ?
                    """,
                    (code, title, category_id, value, status, record_id),
                )
        except sqlite3.IntegrityError as e:
            raise ConflictError("Запис із таким кодом уже існує.") from e

        return {
            "id": record_id,
            "code": code,
            "title": title,
            "category_id": category_id,
            "value": value,
            "status": status,
            "category_name": category_name,
        }


def delete_record(record_id: int) -> None:
    with closing(get_connection()) as conn:
        cursor = conn.execute("SELECT id FROM records WHERE id = ?", (record_id,))
        if not cursor.fetchone():
            raise NotFoundError("Запис для видалення не знайдено.")
        with conn:
            conn.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(records_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    codes = [r["code"] for r in records_data]
    if len(codes) != len(set(codes)):
        raise ConflictError("У пакеті виявлено дублікати кодів.")

    with closing(get_connection()) as conn, conn:
        cat_ids = {r["category_id"] for r in records_data}
        placeholders = ",".join("?" for _ in cat_ids)
        cursor = conn.execute(
            f"SELECT id, name FROM categories WHERE id IN ({placeholders})",
            list(cat_ids),
        )
        cat_map = dict(cursor.fetchall())
        for cid in cat_ids:
            if cid not in cat_map:
                raise NotFoundError(f"Категорію з id {cid} не знайдено.")

        created_records = []
        for r in records_data:
            try:
                cur = conn.execute(
                    """
                        INSERT INTO records (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                    (
                        r["code"],
                        r["title"],
                        r["category_id"],
                        r["value"],
                        r["status"],
                    ),
                )
                created_records.append(
                    {
                        "id": cur.lastrowid,
                        "code": r["code"],
                        "title": r["title"],
                        "category_id": r["category_id"],
                        "value": r["value"],
                        "status": r["status"],
                        "category_name": cat_map[r["category_id"]],
                    }
                )
            except sqlite3.IntegrityError as e:
                raise ConflictError(
                    f"Запис із кодом '{r['code']}' уже існує в системі."
                ) from e

        return created_records
