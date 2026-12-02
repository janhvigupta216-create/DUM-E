from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.conversation import Conversation, Message
from app.services.conversation_service import (
    ConversationNotFoundError,
    add_user_message,
    clear_conversation_messages,
    create_conversation,
    delete_conversation,
    get_conversation,
    list_conversations,
)

router = APIRouter(prefix="/conversations", tags=["conversations"])
Mode = Literal["beginner", "expert"]


class ConversationCreate(BaseModel):
    title: str = Field(default="New conversation", min_length=1, max_length=120)
    model: str | None = Field(default=None, max_length=200)
    mode: Mode = "beginner"

    @field_validator("title")
    @classmethod
    def require_nonblank_title(cls, value: str) -> str:
        title = value.strip()
        if not title:
            raise ValueError("Conversation title must not be blank.")
        return title


class ConversationSummary(BaseModel):
    id: int
    title: str
    model: str | None
    mode: str
    created_at: datetime
    updated_at: datetime
    message_count: int

    model_config = ConfigDict(from_attributes=True)


class MessageRead(BaseModel):
    id: int
    conversation_id: int
    role: str
    content: str
    model: str | None
    mode: str
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ConversationDetail(BaseModel):
    id: int
    title: str
    model: str | None
    mode: str
    created_at: datetime
    updated_at: datetime
    messages: list[MessageRead]

    model_config = ConfigDict(from_attributes=True)


class UserMessageCreate(BaseModel):
    content: str = Field(min_length=1, max_length=8000)

    @field_validator("content")
    @classmethod
    def require_nonblank_content(cls, value: str) -> str:
        content = value.strip()
        if not content:
            raise ValueError("Message content must not be blank.")
        return content


class ClearConversationResponse(BaseModel):
    conversation_id: int
    deleted_messages: int


def _summary(conversation: Conversation, message_count: int) -> ConversationSummary:
    return ConversationSummary(
        id=conversation.id,
        title=conversation.title,
        model=conversation.model,
        mode=conversation.mode,
        created_at=conversation.created_at,
        updated_at=conversation.updated_at,
        message_count=message_count,
    )


@router.post("", response_model=ConversationSummary, status_code=status.HTTP_201_CREATED)
def post_conversation(
    payload: ConversationCreate,
    db: Session = Depends(get_db),
) -> ConversationSummary:
    conversation = create_conversation(
        db,
        title=payload.title,
        model=payload.model,
        mode=payload.mode,
    )
    return _summary(conversation, 0)


@router.get("", response_model=list[ConversationSummary])
def get_conversations(
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    db: Session = Depends(get_db),
) -> list[ConversationSummary]:
    return [_summary(conversation, count) for conversation, count in list_conversations(db, limit=limit)]


@router.get("/{conversation_id}", response_model=ConversationDetail)
def get_conversation_detail(
    conversation_id: int,
    db: Session = Depends(get_db),
) -> Conversation:
    conversation = get_conversation(db, conversation_id)
    if conversation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found.")
    return conversation


@router.get("/{conversation_id}/messages", response_model=list[MessageRead])
def get_conversation_messages(
    conversation_id: int,
    db: Session = Depends(get_db),
) -> list[Message]:
    conversation = get_conversation(db, conversation_id)
    if conversation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found.")
    return conversation.messages


@router.post(
    "/{conversation_id}/messages",
    response_model=MessageRead,
    status_code=status.HTTP_201_CREATED,
)
def post_conversation_message(
    conversation_id: int,
    payload: UserMessageCreate,
    db: Session = Depends(get_db),
) -> Message:
    try:
        return add_user_message(db, conversation_id=conversation_id, content=payload.content)
    except ConversationNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        ) from error


@router.delete(
    "/{conversation_id}/messages",
    response_model=ClearConversationResponse,
)
def delete_conversation_messages(
    conversation_id: int,
    db: Session = Depends(get_db),
) -> ClearConversationResponse:
    try:
        deleted_count = clear_conversation_messages(db, conversation_id)
    except ConversationNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        ) from error
    return ClearConversationResponse(
        conversation_id=conversation_id,
        deleted_messages=deleted_count,
    )


@router.delete("/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_conversation(
    conversation_id: int,
    db: Session = Depends(get_db),
) -> Response:
    if not delete_conversation(db, conversation_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found.")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
