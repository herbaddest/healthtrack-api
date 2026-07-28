import secrets
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, select

from database.session import get_session, create_db_and_tables
from models.user import (
    User, UserCreate, UserResponse, UserUpdate,
    ForgotPasswordRequest, ResetPasswordRequest,
)
from models.patient import Patient, PatientCreate, PatientResponse
from models.blacklist import TokenBlacklist, PasswordResetToken
from auth import (
    hash_password, verify_password, create_access_token, decode_access_token,
    get_current_user, get_current_active_user, get_current_doctor, get_current_admin,
    oauth2_scheme,
)

app = FastAPI(title="HealthTrack API", version="1.0.0")

RESET_TOKEN_EXPIRE_MINUTES = 60


@app.on_event("startup")
def on_startup():
    create_db_and_tables()


# ============================================================
# AUTHENTICATION ENDPOINTS
# ============================================================

@app.post("/register", response_model=UserResponse, status_code=201)
def register_user(user_data: UserCreate, session: Session = Depends(get_session)):
    """
    Register a new user.
    - Checks if username already exists -> 409
    - Checks if email already exists -> 409
    - Hashes the password
    - Creates the user
    - Returns the user (excluding the password)
    """
    if session.exec(select(User).where(User.username == user_data.username)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Username already exists")

    if session.exec(select(User).where(User.email == user_data.email)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already exists")

    db_user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hash_password(user_data.password),
        full_name=user_data.full_name,
        role=user_data.role,
    )
    session.add(db_user)
    session.commit()
    session.refresh(db_user)
    return db_user


@app.post("/login")
def login_user(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session),
):
    """
    Login a user and return a JWT token.
    - Finds user by username
    - Verifies the password
    - Creates a JWT token with the username
    - Returns the token
    """
    user = session.exec(select(User).where(User.username == form_data.username)).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Inactive user account")

    user.last_login = datetime.utcnow()
    session.add(user)
    session.commit()

    access_token = create_access_token(data={"sub": user.username, "role": user.role})
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/logout")
def logout_user(
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """
    Logout a user by blacklisting their current token (Exercise 4).
    The client should also remove the token locally.
    """
    payload = decode_access_token(token)
    exp_timestamp = payload.get("exp")
    expires_at = datetime.utcfromtimestamp(exp_timestamp) if exp_timestamp else datetime.utcnow()

    existing = session.exec(select(TokenBlacklist).where(TokenBlacklist.token == token)).first()
    if not existing:
        session.add(TokenBlacklist(token=token, expires_at=expires_at))
        session.commit()

    return {"message": "Successfully logged out"}


# ============================================================
# PASSWORD RESET (Exercise 2)
# ============================================================

@app.post("/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, session: Session = Depends(get_session)):
    """
    Request a password reset.
    - Finds user by email
    - Generates a reset token (valid 1 hour)
    - Stores the token
    - (Simulates sending an email by returning the token in the response)
    """
    user = session.exec(select(User).where(User.email == payload.email)).first()
    if not user:
        # Don't reveal whether the email exists — same response either way.
        return {"message": "If that email exists, a reset link has been sent."}

    reset_token = secrets.token_urlsafe(32)
    expires_at = datetime.utcnow() + timedelta(minutes=RESET_TOKEN_EXPIRE_MINUTES)

    session.add(PasswordResetToken(user_id=user.id, token=reset_token, expires_at=expires_at))
    session.commit()

    # In production this token would be emailed, not returned in the response.
    return {
        "message": "If that email exists, a reset link has been sent.",
        "reset_token": reset_token,
        "expires_at": expires_at.isoformat(),
    }


@app.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, session: Session = Depends(get_session)):
    """
    Reset the password using a token.
    - Validates the token (exists, unused, not expired)
    - Finds the user
    - Hashes the new password
    - Updates the user
    - Invalidates the token
    """
    reset_entry = session.exec(
        select(PasswordResetToken).where(PasswordResetToken.token == payload.token)
    ).first()

    if not reset_entry:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid reset token")
    if reset_entry.used:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Reset token has already been used")
    if reset_entry.expires_at < datetime.utcnow():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Reset token has expired")

    user = session.get(User, reset_entry.user_id)
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")

    user.hashed_password = hash_password(payload.new_password)
    user.updated_at = datetime.utcnow()
    session.add(user)

    reset_entry.used = True
    session.add(reset_entry)

    session.commit()
    return {"message": "Password has been reset successfully"}


# ============================================================
# PROTECTED PROFILE ENDPOINTS
# ============================================================

@app.get("/users/me", response_model=UserResponse)
def get_current_user_profile(current_user: User = Depends(get_current_active_user)):
    """Get the current user's profile."""
    return current_user


@app.put("/users/me", response_model=UserResponse)
def update_current_user_profile(
    user_update: UserUpdate,
    current_user: User = Depends(get_current_active_user),
    session: Session = Depends(get_session),
):
    """Update the current user's profile."""
    for key, value in user_update.dict(exclude_unset=True).items():
        setattr(current_user, key, value)
    current_user.updated_at = datetime.utcnow()
    session.add(current_user)
    session.commit()
    session.refresh(current_user)
    return current_user


@app.get("/users", response_model=List[UserResponse])
def list_users(
    skip: int = 0,
    limit: int = 10,
    role: Optional[str] = None,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):
    """List all users (admin only)."""
    query = select(User)
    if role:
        query = query.where(User.role == role)
    return session.exec(query.offset(skip).limit(limit)).all()


# ============================================================
# ROLE-BASED ACCESS CONTROL: PATIENT ENDPOINTS (Exercise 3)
# ============================================================

@app.post("/patients", response_model=PatientResponse, status_code=201)
def create_patient_record(
    patient_data: PatientCreate,
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session),
):
    """Create a patient record linking a user to a doctor (doctor/admin only)."""
    target_user = session.get(User, patient_data.user_id)
    if not target_user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")

    existing = session.exec(select(Patient).where(Patient.user_id == patient_data.user_id)).first()
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, "Patient record already exists for this user")

    db_patient = Patient(**patient_data.dict())
    session.add(db_patient)
    session.commit()
    session.refresh(db_patient)
    return db_patient


@app.get("/patients", response_model=List[PatientResponse])
def list_patients(
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session),
):
    """
    List patients. Only doctors and admins can call this.
    Doctors only see their own patients; admins see everyone.
    """
    query = select(Patient)
    if current_user.role == "doctor":
        query = query.where(Patient.doctor_id == current_user.id)
    return session.exec(query).all()


@app.get("/patients/{patient_id}", response_model=PatientResponse)
def get_patient(
    patient_id: int,
    current_user: User = Depends(get_current_active_user),
    session: Session = Depends(get_session),
):
    """Only the patient themselves, their doctor, or an admin can view a patient record."""
    patient = session.get(Patient, patient_id)
    if not patient:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Patient not found")

    is_self = patient.user_id == current_user.id
    is_their_doctor = patient.doctor_id == current_user.id
    is_admin = current_user.role == "admin"

    if not (is_self or is_their_doctor or is_admin):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not authorized to view this patient record")

    return patient
