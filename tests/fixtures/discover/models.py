# Synthetic ORM models for tests. This file is read with ast, never imported.
from django.db import models
from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Interviewer(Base):
    __tablename__ = "interviewers"
    id = Column(Integer, primary_key=True)
    full_name = Column(String(200))
    ip_address: Mapped[str] = mapped_column(String(45))


class Reference(models.Model):
    referee_email = models.EmailField()
    religion = models.CharField(max_length=50)
    page_count = models.IntegerField()

    class Meta:
        db_table = "candidate_references"

    def __str__(self):
        return self.referee_email
