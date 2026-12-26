"""Pydantic models for a decoded provenance token.

A provenance token attests *who caused a unit of work and with which inputs*. It
is minted by Rekuest (the provenance issuer) at each assignment and verified
offline on the consuming/audience end (this library). See ``decode.py`` for the
verification entrypoint.
"""

import datetime
import logging
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

from authentikate.base_models import coerce_aud_to_list, coerce_unix_to_datetime
from authentikate.errors import UnsupportedCanonicalizationError
from authentikate.provenance import canonical

logger = logging.getLogger(__name__)


class Actor(BaseModel):
    """The actor a provenance token is issued to: the executing agent.

    The verifier binds these against the agent's own auth token (see
    ``verify.verify_actor``).
    """

    model_config = ConfigDict(extra="ignore")

    sub: str
    """The executing agent's user sub."""
    cid: str
    """The executing agent's OAuth client_id."""
    iss: str | None = None
    """The issuer that authenticated the agent, when the minter supplies it.

    ``sub`` is only unique *per issuer* (see the ``(sub, iss)`` uniqueness
    constraint on the user model), so binding it alone is ambiguous across
    issuers. Optional for compatibility with minters that do not yet emit it;
    ``verify.verify_actor`` checks it whenever it is present.
    """


class ProvenanceToken(BaseModel):
    """A decoded, signature-verified provenance token.

    Standard registered claims keep their canonical names; Rekuest's own claims
    use compact three-letter symbols.
    """

    model_config = ConfigDict(extra="ignore")

    # --- registered claims ---
    iss: str
    """The provenance issuer id (e.g. "rekuest")."""
    aud: list[str]
    """The target services the token is scoped to (always a list, never wildcard)."""
    sub: str
    """The immediate causer of this hop (the request principal)."""
    act: Actor
    """The actor the token is issued to (the executing agent)."""
    iat: datetime.datetime
    """Issued-at."""
    exp: datetime.datetime
    """Expiry."""
    jti: str
    """Unique per token; the verifier enforces single-use."""

    # --- rekuest provenance claims ---
    tsk: str
    """This assignation id."""
    ptk: str | None = None
    """Immediate parent assignation id (None if this is the root)."""
    rtk: str
    """Root assignation id of the whole tree (== tsk when this is the root)."""
    rcb: str
    """The human principal at the root of the tree (always human)."""
    org: str | None = None
    """The organization the task runs in, ``"<iss>#<org>"`` (None from an older issuer)."""
    ahs: str
    """SHA-256 of the canonicalized args."""
    aha: str
    """The canonicalization algorithm/version, so a verifier can recompute ahs."""
    arg: dict[str, Any] | None = None
    """The args themselves, as signed. None from an older issuer, or when they were too large
    to carry. Read them through :attr:`args`, which checks them against ``ahs``."""
    aid: str | None = None
    """The id of the action that ran, on the issuing rekuest (None from an older issuer)."""
    ach: str | None = None
    """The action's hash: the same function on any rekuest instance (None from an older issuer)."""
    anm: str | None = None
    """The action's name when the task was assigned (None from an older issuer)."""

    raw: str
    """The raw original token string."""

    @field_validator("aud", mode="before")
    @classmethod
    def aud_to_list(cls, v: str | list[str] | None) -> list[str] | None:
        """Convert the aud to a list"""
        return coerce_aud_to_list(v)

    @field_validator("iat", mode="before")
    @classmethod
    def iat_to_datetime(cls, v: int) -> datetime.datetime | None:
        """Convert the iat to a datetime object"""
        return coerce_unix_to_datetime(v)

    @field_validator("exp", mode="before")
    @classmethod
    def exp_to_datetime(cls, v: int) -> datetime.datetime | None:
        """Convert the exp to a datetime object"""
        return coerce_unix_to_datetime(v)

    @property
    def is_root(self) -> bool:
        """Whether this token is the root of its causal tree."""
        return self.ptk is None

    @property
    def args(self) -> dict[str, Any] | None:
        """The args the task ran with, or None when the token does not say.

        Only args that hash to ``ahs`` are given out: the hash is what everybody compares by,
        so args that disagree with it would be a second, different story. They are dropped with
        a warning; the rest of the token stays good.
        """
        if self.arg is None:
            return None
        try:
            matches = self.verify_args(self.arg)
        except UnsupportedCanonicalizationError as exc:
            logger.warning("Ignoring the args of task %s: %s", self.tsk, exc)
            return None
        if not matches:
            logger.warning(
                "Ignoring the args of task %s: they do not match the token's args hash",
                self.tsk,
            )
            return None
        return self.arg

    def has_audience(self, service: str) -> bool:
        """Whether ``service`` is one of the token's target audiences."""
        return service in self.aud

    def verify_args(self, args: object) -> bool:
        """Whether ``args`` canonically hash to this token's ``ahs``.

        Recomputes the hash using the canonicalization named by ``aha``.

        Raises
        ------
        UnsupportedCanonicalizationError
            When ``aha`` names a canonicalization this verifier cannot reproduce.
        """
        return canonical.args_hash(args, self.aha) == self.ahs
