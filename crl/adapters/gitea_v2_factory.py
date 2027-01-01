"""Build the bounded Gitea transport for on-demand source reads."""

from ..config_v2 import AdapterV2, ConfigV2Error, ValidatedConfigDocument
from ..config_v2_assembly import SecretResolver
from ..http_transport import BoundedHTTPTransport


class GiteaV2AssemblyError(ConfigV2Error):
    pass


def _resolve_secret(
    resolver: SecretResolver, selector: str, what: str,
) -> str:
    value = resolver.resolve(selector)
    if not isinstance(value, str) or not value:
        raise GiteaV2AssemblyError(
            f"required {what} secret is missing or empty")
    return value


def gitea_transport(doc: ValidatedConfigDocument, adapter_v2: AdapterV2,
                    resolver: SecretResolver) -> BoundedHTTPTransport:
    credential = adapter_v2.credential
    assert credential is not None  # config validator guarantees this
    bearer_token: str | None = None
    if credential.type == "bearer_env":
        bearer_token = _resolve_secret(
            resolver, credential.token_env, "gitea bearer",
        )
    elif credential.type != "none":
        raise GiteaV2AssemblyError(
            "gitea credential type is invalid")

    limits = doc.limits
    transport = BoundedHTTPTransport(
        timeout_seconds=limits.request_timeout_seconds,
        max_response_bytes=limits.max_response_bytes,
    )
    if bearer_token is not None:
        transport.authorize_gitea(bearer_token)
    # credential.type == "none": deliberately anonymous — never authorize.
    return transport
