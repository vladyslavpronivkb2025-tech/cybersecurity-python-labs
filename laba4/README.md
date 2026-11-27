# Лабораторна робота №4

## Тема
Інтеграція із зовнішніми Web API та автоматизоване
тестування Python-коду.

## Варіант №1

Мережевий вектор атаки.

Умова відбору:
- baseScore >= 7.0
- attackVector == NETWORK

Якщо обидві умови виконуються, результат — review.

## Встановлення залежностей

```bash
pip install -r requirements.txt
```

## Локальний запуск

```bash
python -m laba4.main --cve CVE-2099-10001 --input laba4/data/nvd_sample.json
```

## Запуск через NVD API

```bash
python -m laba4.main --cve CVE-2021-44228
```

## Формат звіту

Програма формує JSON-звіт, який містить:
- cve_id — ідентифікатор вразливості;
- variant — номер варіанта;
- description — опис;
- vuln_status — статус;
- cvss_version — версія CVSS;
- score — оцінка;
- score_source — джерело оцінки;
- vector — вектор CVSS;
- rule — правило відбору;
- observed — отримане значення;
- decision — результат аналізу.

## Можливі результати

- review — відповідає правилу відбору;
- other — не відповідає правилу;
- not_found — запис не знайдено;
- rejected — запис відхилено;
- insufficient_data — недостатньо даних.

## Тестування

```bash
python -m pytest laba4/tests -q
```

Тести виконуються без справжніх мережевих запитів.

## Перевірка стилю коду

```bash
ruff check laba4
ruff format --check laba4
```