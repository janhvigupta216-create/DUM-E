from dataclasses import dataclass
from typing import Literal

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, selectinload

from app.config import settings
from app.models.conversation import Conversation, Message, utc_now
from app.services.ollama import OllamaError, OllamaService, ollama_service

ChatMode = Literal["beginner", "expert"]


class ConversationNotFoundError(Exception):
    pass


class RetryMessageError(Exception):
    pass


@dataclass(frozen=True)
class ChatTurn:
    conversation: Conversation
    user_message: Message
    assistant_message: Message


@dataclass(frozen=True)
class PreparedChatTurn:
    conversation: Conversation
    user_message: Message
    ollama_messages: list[dict[str, str]]


def create_conversation(
    db: Session,
    *,
    title: str = "New conversation",
    model: str | None = None,
    mode: ChatMode = "beginner",
) -> Conversation:
    conversation = Conversation(title=title.strip(), model=model, mode=mode)
    db.add(conversation)
    db.commit()
    db.refresh(conversation)
    return conversation


def list_conversations(db: Session, *, limit: int = 100) -> list[tuple[Conversation, int]]:
    statement = (
        select(Conversation, func.count(Message.id).label("message_count"))
        .outerjoin(Message)
        .group_by(Conversation.id)
        .order_by(Conversation.updated_at.desc(), Conversation.id.desc())
        .limit(limit)
    )
    return [(conversation, count) for conversation, count in db.execute(statement)]


def get_conversation(db: Session, conversation_id: int) -> Conversation | None:
    statement = (
        select(Conversation)
        .options(selectinload(Conversation.messages))
        .where(Conversation.id == conversation_id)
    )
    return db.scalar(statement)


def add_user_message(
    db: Session,
    *,
    conversation_id: int,
    content: str,
) -> Message:
    conversation = db.get(Conversation, conversation_id)
    if conversation is None:
        raise ConversationNotFoundError
    message = Message(
        conversation_id=conversation_id,
        role="user",
        content=content,
        model=conversation.model,
        mode=conversation.mode,
        status="sent",
    )
    conversation.updated_at = utc_now()
    db.add(message)
    db.commit()
    db.refresh(message)
    return message


def clear_conversation_messages(db: Session, conversation_id: int) -> int:
    conversation = db.get(Conversation, conversation_id)
    if conversation is None:
        raise ConversationNotFoundError
    result = db.execute(
        delete(Message).where(Message.conversation_id == conversation_id)
    )
    conversation.title = "New conversation"
    conversation.updated_at = utc_now()
    db.commit()
    return result.rowcount or 0


def delete_conversation(db: Session, conversation_id: int) -> bool:
    conversation = db.get(Conversation, conversation_id)
    if conversation is None:
        return False
    db.delete(conversation)
    db.commit()
    return True


def _update_title_if_new(conversation: Conversation, first_message: str) -> None:
    if conversation.title == "New conversation":
        title = " ".join(first_message.split())
        conversation.title = title[:117] + "..." if len(title) > 120 else title


def prepare_conversation_reply(
    db: Session,
    *,
    model: str,
    mode: ChatMode,
    message: str | None,
    conversation_id: int | None,
    retry_message_id: int | None = None,
    legacy_history: list[dict[str, str]] | None = None,
) -> PreparedChatTurn:
    if retry_message_id is not None:
        if conversation_id is None:
            raise RetryMessageError("A conversation is required to retry a message.")
        conversation = db.get(Conversation, conversation_id)
        user_message = db.get(Message, retry_message_id)
        if conversation is None:
            raise ConversationNotFoundError
        if (
            user_message is None
            or user_message.conversation_id != conversation_id
            or user_message.role != "user"
            or user_message.status != "failed"
        ):
            raise RetryMessageError("Only a failed user message in this conversation can be retried.")
        user_message.status = "pending"
        user_message.model = model
        user_message.mode = mode
    else:
        if message is None:
            raise ValueError("A message is required.")
        if conversation_id is None:
            conversation = create_conversation(db, model=model, mode=mode)
            for prior in legacy_history or []:
                db.add(
                    Message(
                        conversation_id=conversation.id,
                        role=prior["role"],
                        content=prior["content"],
                        model=model,
                        mode=mode,
                        status="sent",
                    )
                )
        else:
            conversation = db.get(Conversation, conversation_id)
            if conversation is None:
                raise ConversationNotFoundError
        user_message = Message(
            conversation_id=conversation.id,
            role="user",
            content=message,
            model=model,
            mode=mode,
            status="pending",
        )
        db.add(user_message)

    conversation.model = model
    conversation.mode = mode
    _update_title_if_new(conversation, user_message.content)
    conversation.updated_at = utc_now()
    db.commit()
    db.refresh(user_message)

    history_statement = (
        select(Message)
        .where(
            Message.conversation_id == conversation.id,
            Message.id < user_message.id,
            Message.status == "sent",
        )
        .order_by(Message.id.desc())
        .limit(settings.chat_context_max_messages - 1)
    )
    history = list(reversed(db.scalars(history_statement).all()))
    selected_history: list[dict[str, str]] = []
    remaining_chars = max(0, settings.chat_context_max_chars - len(user_message.content))
    for prior in reversed(history):
        if len(prior.content) > remaining_chars:
            break
        selected_history.append({"role": prior.role, "content": prior.content})
        remaining_chars -= len(prior.content)
    ollama_messages = list(reversed(selected_history))
    ollama_messages.append({"role": "user", "content": user_message.content})
    return PreparedChatTurn(conversation, user_message, ollama_messages)


def complete_conversation_reply(
    db: Session,
    prepared: PreparedChatTurn,
    *,
    model: str,
    mode: ChatMode,
    response: str,
) -> ChatTurn:
    prepared.user_message.status = "sent"
    assistant_message = Message(
        conversation_id=prepared.conversation.id,
        role="assistant",
        content=response,
        model=model,
        mode=mode,
        status="sent",
    )
    prepared.conversation.updated_at = utc_now()
    db.add(assistant_message)
    db.commit()
    db.refresh(prepared.user_message)
    db.refresh(assistant_message)
    return ChatTurn(prepared.conversation, prepared.user_message, assistant_message)


def fail_conversation_reply(db: Session, prepared: PreparedChatTurn) -> None:
    if prepared.user_message.status == "pending":
        prepared.user_message.status = "failed"
        db.commit()


async def generate_conversation_reply(
    db: Session,
    *,
    model: str,
    mode: ChatMode,
    message: str | None,
    conversation_id: int | None,
    retry_message_id: int | None = None,
    legacy_history: list[dict[str, str]] | None = None,
    ollama: OllamaService | None = None,
) -> ChatTurn:
    prepared = prepare_conversation_reply(
        db,
        model=model,
        mode=mode,
        message=message,
        conversation_id=conversation_id,
        retry_message_id=retry_message_id,
        legacy_history=legacy_history,
    )
    try:
        response = await (ollama or ollama_service).chat(
            model,
            prepared.ollama_messages,
            mode=mode,
        )
    except OllamaError:
        fail_conversation_reply(db, prepared)
        raise
    return complete_conversation_reply(
        db,
        prepared,
        model=model,
        mode=mode,
        response=response,
    )
