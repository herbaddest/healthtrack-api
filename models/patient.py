from datetime import datetime
from typing import Optional

from sqlmodel import SQLModel, Field


class Patient(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", unique=True, index=True)
    doctor_id: Optional[int] = Field(default=None, foreign_key="user.id", index=True)
    medical_history: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


class PatientCreate(SQLModel):
    user_id: int
    doctor_id: Optional[int] = None
    medical_history: Optional[str] = None


class PatientUpdate(SQLModel):
    doctor_id: Optional[int] = None
    medical_history: Optional[str] = None


class PatientResponse(SQLModel):
    id: int
    user_id: int
    doctor_id: Optional[int]
    medical_history: Optional[str]
    created_at: datetime
