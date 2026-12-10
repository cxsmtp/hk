from __future__ import annotations

from typing import Any, Callable, Generic, Sequence, TypeVar

from pydantic import BaseModel


T = TypeVar("T")

#: The largest page a list route answers (the console asks for up to 1000 rows on its overview pages) and the last
#: page number it accepts: a bigger number is a 422, never an integer overflow in the database's OFFSET.
MAX_PAGE_SIZE = 1000
MAX_PAGE = 1_000_000


class ListEnvelope(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


def _safe(page: int, page_size: int) -> tuple[int, int]:
    return min(MAX_PAGE, max(1, int(page))), min(MAX_PAGE_SIZE, max(1, int(page_size)))


def paginate_rows(rows: Sequence[T], *, page: int = 1, page_size: int = 50) -> tuple[list[T], int, int, int]:
    safe_page, safe_page_size = _safe(page, page_size)
    total = len(rows)
    start = (safe_page - 1) * safe_page_size
    end = start + safe_page_size
    return list(rows[start:end]), total, safe_page, safe_page_size


def paginate_query(
    db: Any,
    stmt: Any,
    *,
    page: int = 1,
    page_size: int = 50,
    transform: Callable[[Any], T],
) -> tuple[list[T], int, int, int]:
    """One page of a SELECT, counted and cut in the database (OFFSET / LIMIT), not by loading every row."""

    from sqlalchemy import func, select

    safe_page, safe_page_size = _safe(page, page_size)
    total = int(db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0)
    rows = db.scalars(stmt.offset((safe_page - 1) * safe_page_size).limit(safe_page_size)).all()
    return [transform(row) for row in rows], total, safe_page, safe_page_size
