from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.activity import Activity

router = APIRouter(tags=["activities"])
ActivityStatus = Literal["recorded", "in_progress", "completed", "warning", "failed"]


class ActivityCreate(BaseModel):
    activity_type: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=180)
    description: str | None = Field(default=None, max_length=2000)
    status: ActivityStatus = "recorded"

    @field_validator("activity_type", "title")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field must not be blank.")
        return value


class ActivityRead(BaseModel):
    id: int
    activity_type: str
    title: str
    description: str | None
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


@router.get("/activities", response_model=list[ActivityRead])
def list_activities(
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    db: Session = Depends(get_db),
) -> list[Activity]:
    statement = select(Activity).order_by(Activity.created_at.desc(), Activity.id.desc()).limit(limit)
    return list(db.scalars(statement))


@router.post(
    "/activities",
    response_model=ActivityRead,
    status_code=status.HTTP_201_CREATED,
)
def create_activity(payload: ActivityCreate, db: Session = Depends(get_db)) -> Activity:
    activity = Activity(**payload.model_dump())
    db.add(activity)
    db.commit()
    db.refresh(activity)
    return activity
