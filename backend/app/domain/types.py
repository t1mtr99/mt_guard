"""Domain types mirroring the MCD.

transaction_type and legal_form are classes (not plain strings); usual_locations is a
List[str]. These types are used by the services and serialized to the API.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class UserType(str, Enum):
    """Person or organization. Never stored on USER: derived from P_USER / ORG_USER membership."""
    PERSON = "P"
    ORGANIZATION = "ORG"


class TransactionType(str, Enum):
    P2P = "P2P"
    P2B = "P2B"
    B2B = "B2B"

    @classmethod
    def derive(cls, sender: UserType, receiver: UserType) -> "TransactionType | None":
        """MCD consistency rule: P->P = P2P, P->ORG = P2B, ORG->ORG = B2B.

        ORG->P is not defined by the reference documents, so it returns None and the
        transaction is rejected (documented as an open decision).
        """
        return _DERIVATION.get((UserType(sender), UserType(receiver)))


_DERIVATION = {
    (UserType.PERSON, UserType.PERSON): TransactionType.P2P,
    (UserType.PERSON, UserType.ORGANIZATION): TransactionType.P2B,
    (UserType.ORGANIZATION, UserType.ORGANIZATION): TransactionType.B2B,
}


class TransactionStatus(str, Enum):
    """Decision status of a transaction."""
    APPROVED = "APPROVED"   # legitimate, allowed to proceed
    REVIEW = "REVIEW"       # suspicious, needs manual investigation
    REJECTED = "REJECTED"   # declined after review (not necessarily fraud), must not proceed
    BLOCKED = "BLOCKED"     # fraudulent / high risk, must not proceed


@dataclass(frozen=True)
class LegalForm:
    """Legal form of an organization. Values are administered in the legal_form table."""
    code: str
    label: str
    description: str | None = None

    def to_dict(self) -> dict:
        return {"code": self.code, "label": self.label, "description": self.description}


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class UsualLocations:
    """usual_locations : List<String> (ordered, unique, never a single string)."""
    items: list[str] = field(default_factory=list)


ALERT_STATUSES = ("new", "investigating", "escalated", "confirmed_fraud", "false_positive", "closed")
ROLES = ("admin", "analyst", "viewer")
