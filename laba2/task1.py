from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

PBKDF2_ITERATIONS = 100_000
SALT_LENGTH = 16
SESSION_TIMEOUT_SEC = 900

EMAIL_REGEX = re.compile(r"^[a-zA-Z][a-zA-Z0-9._-]{2,63}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


class User:
    """Клас користувача системи з безпечним зберіганням пароля."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
        password: str | None = None,
    ) -> None:
        self.username: str = username
        self.email = email
        self.role: str = role
        self.active: bool = active
        self.__password_hash: bytes = b""
        self.__password_salt: bytes = b""

        if password is not None:
            self.set_password(password)

    @property
    def email(self) -> str:
        """Повертає електронну пошту користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Встановлює електронну пошту після перевірки регулярним виразом."""
        if not isinstance(value, str) or not EMAIL_REGEX.match(value):
            raise ValueError(f"Некоректний формат email: '{value}'")
        self._email = value

    def set_password(self, password: str) -> None:
        """Хешує пароль за допомогою PBKDF2-HMAC-SHA256 із випадковою сіллю."""
        if not password:
            raise ValueError("Пароль не може бути порожнім.")
        salt = os.urandom(SALT_LENGTH)
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = pwd_hash

    def check_password(self, password: str) -> bool:
        """Перевіряє пароль за допомогою захищеного від timing-атак порівняння."""
        if not self.__password_hash or not self.__password_salt:
            return False
        candidate_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(self.__password_hash, candidate_hash)

    def deactivate(self) -> None:
        """Деактивує обліковий запис користувача."""
        self.active = False

    def __str__(self) -> str:
        status = "active" if self.active else "inactive"
        return f"User(username='{self.username}', email='{self.email}', role='{self.role}', status='{status}')"


class Admin(User):
    """Клас адміністратора, що успадковує User і додає керування дозволами."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "admin",
        active: bool = True,
        password: str | None = None,
        permissions: set[str] | list[str] | None = None,
    ) -> None:
        super().__init__(username, email, role=role, active=active, password=password)
        self.permissions: set[str] = (
            set(permissions) if permissions is not None else set()
        )

    def grant_permission(self, permission: str) -> None:
        """Надає адміністратору вказаний дозвіл."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Відкликає дозвіл у адміністратора."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевіряє наявність дозволу."""
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) if self.permissions else "none"
        status = "active" if self.active else "inactive"
        return (
            f"Admin(username='{self.username}', email='{self.email}', "
            f"role='{self.role}', status='{status}', permissions=[{perms}])"
        )


class Session:
    """Клас сеансу користувача з контролем часу активності в UTC."""

    def __init__(
        self,
        ip: str,
        login_time: datetime | None = None,
        last_activity: datetime | None = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        self.ip: str = ip
        self.login_time: datetime = login_time if login_time is not None else now
        self.last_activity: datetime = (
            last_activity if last_activity is not None else now
        )

    def touch(self) -> None:
        """Оновлює час останньої активності до поточного часу UTC."""
        self.last_activity = datetime.now(timezone.utc)

    def is_active(self, timeout_sec: int) -> bool:
        """Перевіряє, чи не минув таймаут сеансу."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним числом.")
        now = datetime.now(timezone.utc)
        return (now - self.last_activity) <= timedelta(seconds=timeout_sec)

    def __str__(self) -> str:
        return (
            f"Session(ip='{self.ip}', login_time='{self.login_time.isoformat()}', "
            f"last_activity='{self.last_activity.isoformat()}')"
        )


@dataclass
class AuditEntry:
    """Запис у журналі аудиту."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Клас журналу аудиту для збереження подій безпеки."""

    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> None:
        """Додає новий запис із поточною міткою часу UTC."""
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc),
            username=username,
            action=action,
        )
        self.entries.append(entry)

    def show_all(self) -> None:
        """Виводить усі записи журналу аудиту в консоль."""
        print("=== Audit Log ===")
        for entry in self.entries:
            ts = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(f"[{ts}] user='{entry.username}' action='{entry.action}'")


class UserAccount:
    """Обліковий запис, що об'єднує User, Session та AuditLog через композицію."""

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.user: User = user
        self.session: Session | None = session
        self.audit_log: AuditLog = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        """Виконує автентифікацію користувача та створює сеанс у разі успіху."""
        if (
            self.user.username != username
            or not self.user.active
            or not self.user.check_password(password)
        ):
            self.audit_log.add_log(username, "login_failure")
            return False

        self.session = Session(ip=ip)
        self.session.touch()
        self.audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        """Перевіряє наявність активного сеансу без подовження його дії."""
        if self.session is None:
            return False
        return self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self) -> None:
        """Завершує активний сеанс та фіксує подію у журналі аудиту."""
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str) -> User | Session | AuditLog | None:
        if key == "user":
            return self.user
        if key == "session":
            return self.session
        if key == "audit_log":
            return self.audit_log
        raise KeyError(f"Доступ заборонено або невідомий ключ: '{key}'")

    def __setitem__(self, key: str, value: object) -> None:
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("Значення для ключа 'user' має бути екземпляром User.")
            self.user = value
        elif key == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError(
                    "Значення для ключа 'session' має бути Session або None."
                )
            self.session = value
        elif key == "audit_log":
            if not isinstance(value, AuditLog):
                raise TypeError(
                    "Значення для ключа 'audit_log' має бути екземпляром AuditLog."
                )
            self.audit_log = value
        else:
            raise KeyError(f"Доступ заборонено або невідомий ключ: '{key}'")
