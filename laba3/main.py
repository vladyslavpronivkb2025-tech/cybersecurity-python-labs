from contextlib import asynccontextmanager  # noqa: I001

from fastapi import FastAPI
from shared import student

from laba3 import config
from laba3.database import initialize_database
from laba3.routers import categories, records


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title=config.DOMAIN_TITLE,
    description=config.DOMAIN_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping", tags=["Service"], summary="Перевірка доступності сервісу")
def ping():
    return {"status": "ok"}


@app.get("/student", tags=["Service"], summary="Інформація про автора роботи")
def get_student():
    return {
        "student_name": getattr(student, "STUDENT_NAME", "Владислав Пронів"),
        "group_name": getattr(student, "GROUP_NAME", "КБ-209"),
        "variant_number": getattr(student, "VARIANT_NUMBER", 1),
    }
