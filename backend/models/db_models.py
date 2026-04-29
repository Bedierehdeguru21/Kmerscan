"""
kmerScan Database Models
SQLAlchemy 2.0 with asyncpg
"""
from datetime import datetime
from typing import Optional, Any
from sqlalchemy import (
    BigInteger, SmallInteger, Text, Boolean, Integer,
    TIMESTAMP, Index, CheckConstraint, text
)
from sqlalchemy.dialects.postgresql import BYTEA, JSONB, INET
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import func


class Base(DeclarativeBase):
    pass


class Threat(Base):
    __tablename__ = "threats"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    url_hash: Mapped[bytes] = mapped_column(
        BYTEA,
        nullable=False,
        unique=True,
        # Generated column - handled at DB level via init.sql
    )
    domain: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    risk_level: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        # 1=Low, 2=Medium, 3=High
    )
    category: Mapped[str] = mapped_column(Text, nullable=False, default="unknown")
    source: Mapped[str] = mapped_column(Text, nullable=False, default="manual")
    first_seen: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=func.now()
    )
    last_checked: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    metadata_: Mapped[Optional[dict[str, Any]]] = mapped_column(
        "metadata", JSONB, nullable=True, default=dict
    )

    __table_args__ = (
        CheckConstraint("risk_level BETWEEN 1 AND 3", name="ck_risk_level_range"),
        Index("idx_threats_risk_level", "risk_level"),
        Index(
            "idx_threats_high_risk_recent",
            "risk_level", "last_checked",
            postgresql_where=text("risk_level = 3"),
        ),
    )

    def __repr__(self) -> str:
        return f"<Threat domain={self.domain!r} risk={self.risk_level}>"


class SafeList(Base):
    __tablename__ = "safe_list"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    url_hash: Mapped[bytes] = mapped_column(BYTEA, nullable=False, unique=True)
    added_by: Mapped[str] = mapped_column(Text, nullable=False, default="user")
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=func.now()
    )


class URLReport(Base):
    __tablename__ = "url_reports"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    reporter_ip: Mapped[Optional[str]] = mapped_column(INET, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=func.now()
    )
    reviewed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
