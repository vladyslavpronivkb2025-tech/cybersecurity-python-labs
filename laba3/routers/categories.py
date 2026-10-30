from fastapi import APIRouter, HTTPException, Path, status

from laba3 import repository
from laba3.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get("", response_model=list[CategoryRead], summary="Отримати список категорій")
def get_categories():
    return repository.get_all_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
)
def create_category(payload: CategoryCreate):
    try:
        return repository.create_category(name=payload.name)
    except repository.ConflictError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e)) from e


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
)
def delete_category(category_id: int = Path(gt=0)):
    try:
        repository.delete_category(category_id=category_id)
    except repository.NotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e)) from e
    except repository.ConflictError as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e)) from e
