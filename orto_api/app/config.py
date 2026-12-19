import os
import re
from typing import Any, Dict, List, Literal, Optional

import structlog
import yaml
from pydantic import BaseModel, Field

LOGGER = structlog.getLogger(__name__)

_var_matcher = re.compile(r"\${([^}^{]+)}")
_tag_matcher = re.compile(r"[^$]*\${([^}^{]+)}.*")


class RateLimitConfig(BaseModel):
    enabled: bool = Field(default=False)
    limit: str = Field(default="100/minute")


class AuthConfig(BaseModel):
    type: Optional[Literal["http_bearer", "http_basic"]] = Field(default=None)
    token: Optional[str] = Field(default=None)
    username: Optional[str] = Field(default=None)
    password: Optional[str] = Field(default=None)
    # Explicit opt-out of authentication. Dangerous: API is open to everyone.
    insecure_disable: bool = Field(default=False)
    # Believe X-Forwarded-For (its last entry) only when a reverse proxy you run sets it.
    trust_forwarded: bool = Field(default=False)


class TracingConfig(BaseModel):
    # "none" = no tracing (the default): the console exporter wrote about 4 MB of span text
    # in 18 minutes. Switch on with TRACING_EXPORTER=console (or otel_http).
    exporter: Literal["none", "otel_http", "console"] = Field(default="none")
    endpoint: Optional[str] = Field(default=None)


class MetricsConfig(BaseModel):
    exporter: Literal["otel_http", "prometheus", "console"] = Field(default="console")
    endpoint: Optional[str] = Field(default=None)
    # /metrics is off unless the owner turns it on (and then it needs the admin token)
    expose: bool = Field(default=False)


class AppConfig(BaseModel):
    name: Optional[str] = Field(default="Orto API")
    log_level: Optional[str] = Field(default="INFO")
    log_json: Optional[bool] = Field(default=False)
    scan_fail_fast: Optional[bool] = Field(default=False)
    scan_prompt_timeout: Optional[int] = Field(default=10)
    scan_output_timeout: Optional[int] = Field(default=30)
    lazy_load: Optional[bool] = Field(default=False)
    # scanners a request's scanners_suppress can never switch off (the request is ignored)
    unsuppressable_scanners: List[str] = Field(
        default_factory=lambda: ["PrivateData", "PromptInjection", "Toxicity"]
    )


class AuditConfig(BaseModel):
    """Logbook of every decision (no user text). On by default in the API."""

    enabled: bool = Field(default=True)
    path: str = Field(default="./orto_audit.db")
    retention_days: int = Field(default=90, ge=1)  # ordinary "allowed" records
    # blocked, waiting, a person's answers, money actions, limit changes, store resets
    important_days: int = Field(default=365, ge=1)
    key_path: Optional[str] = Field(default=None)  # default: <path>.key


class HelperTokenConfig(BaseModel):
    """A token for one AI helper's system: it may only call POST /check/action, and only
    for the helper ids listed here (never /audit or the scan endpoints)."""

    token: str = Field()
    helpers: List[str] = Field()


class ApprovalsConfig(BaseModel):
    """Actions waiting for a person's YES (assistant rules "needs a person for: ...")."""

    path: Optional[str] = Field(default=None)  # default: orto_approvals.db next to the logbook
    minutes: int = Field(default=30, ge=1, le=1440)  # no answer in time counts as NO
    # The /approvals page sets its login cookie with "Secure" when the request came in over
    # https. Behind a proxy that ends https, set this to true.
    secure_cookie: bool = Field(default=False)


class SmtpConfig(BaseModel):
    """The business's own mail server, for the dashboard's emails (backup login code,
    forgot-password link). Put the password in an environment variable, e.g.
    password: ${SMTP_PASSWORD:}."""

    host: str = Field()
    port: int = Field(default=587, ge=1, le=65535)
    username: Optional[str] = Field(default=None)
    password: Optional[str] = Field(default=None)
    from_address: str = Field()
    security: Literal["starttls", "tls"] = Field(default="starttls")


class DashboardConfig(BaseModel):
    """The business's own dashboard at /dashboard (own login, two-step, money screen)."""

    enabled: bool = Field(default=True)
    path: Optional[str] = Field(default=None)  # default: orto_accounts.db next to the logbook
    # The address people open Orto at, e.g. https://orto.example.test. Needed for the
    # forgot-password link (never taken from the request, so a fake Host header cannot
    # send people a link to another site).
    site_url: Optional[str] = Field(default=None)
    secure_cookie: bool = Field(default=False)  # set true behind a proxy that ends https
    smtp: Optional[SmtpConfig] = Field(default=None)
    # Phone/PC alerts (Web Push): on by default, each device still opts in from Settings.
    alerts: bool = Field(default=True)
    # Who push services may contact about Orto's alerts (the VAPID "sub"): a mailto: or
    # https: address. Default: site_url, else a placeholder. Never the account's email.
    push_contact: Optional[str] = Field(default=None)
    # Switch on a new assistant ("Add assistant") from the dashboard: PIN + code, 24 hours,
    # Orto makes its helper token. false: off (dashboard-switched assistants do not work;
    # only the job_cards above, which also win on a name clash).
    switch_on: bool = Field(default=True)


class ScannerConfig(BaseModel):
    type: str
    params: Optional[Dict] = Field(default_factory=dict)


class Config(BaseModel):
    input_scanners: List[ScannerConfig] = Field()
    output_scanners: List[ScannerConfig] = Field()
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    auth: Optional[AuthConfig] = Field(default=None)
    app: AppConfig = Field(default_factory=AppConfig)
    tracing: Optional[TracingConfig] = Field(default=None)
    metrics: Optional[MetricsConfig] = Field(default=None)
    # Agent protection policy (see orto/agent_guard/policy.py). None = block every action.
    agent_guard: Optional[Dict[str, Any]] = Field(default=None)
    # Assistant rules files (see docs/get_started/job_card.md); POST /check/action picks one by helper_id.
    job_cards: List[str] = Field(default_factory=list)
    helper_tokens: List[HelperTokenConfig] = Field(default_factory=list)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    approvals: ApprovalsConfig = Field(default_factory=ApprovalsConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)


def _path_constructor(_loader: Any, node: Any):
    def replace_fn(match):
        envparts = f"{match.group(1)}:".split(":")
        return os.environ.get(envparts[0], envparts[1])

    return _var_matcher.sub(replace_fn, node.value)


def load_yaml(filename: str) -> dict:
    yaml.add_implicit_resolver("!envvar", _tag_matcher, None, yaml.SafeLoader)
    yaml.add_constructor("!envvar", _path_constructor, yaml.SafeLoader)
    try:
        with open(filename, "r") as f:
            return yaml.safe_load(f.read())
    except (FileNotFoundError, PermissionError, yaml.YAMLError) as exc:
        LOGGER.error("Error loading YAML file", exception=exc)
        return dict()


def get_config(file_name: str) -> Optional[Config]:
    LOGGER.debug("Loading config file", file_name=file_name)

    conf = load_yaml(file_name)
    if conf == {}:
        return None

    return Config(**conf)
