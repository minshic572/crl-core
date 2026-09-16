"""Pure exact token-realm authorization contract."""

from __future__ import annotations

import dataclasses


@dataclasses.dataclass(frozen=True)
class TokenRealmEntry:
    """One startup-frozen exact token-realm table entry.

    ``realm_url`` and ``service`` identify the exact challenge binding.
    Credential values belong only to this entry; two ``None`` values mean
    an explicitly anonymous exchange.  The values remain process-local and
    are never exposed by the representation.
    """

    realm_url: str
    service: str
    username: str | None = None
    password: str | None = None

    def __repr__(self) -> str:
        return (
            f"TokenRealmEntry(realm_url={self.realm_url!r}, "
            f"service={self.service!r}, credential="
            f"{'none' if self.username is None and self.password is None else 'basic'})"
        )
