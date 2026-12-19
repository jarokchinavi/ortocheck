from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, StrictBool


class ScanPromptRequest(BaseModel):
    prompt: str = Field(title="Prompt")
    scanners_suppress: List[str] = Field(title="Scanners to suppress", default=[])


class ScanPromptResponse(BaseModel):
    suppress_ignored: List[str] = Field(
        title="Scanners named in scanners_suppress that cannot be switched off (they ran)",
        default_factory=list,
    )
    is_valid: bool = Field(title="Whether the prompt is safe")
    scanners: Dict[str, float] = Field(title="Risk scores of individual scanners")


class AnalyzePromptRequest(ScanPromptRequest):
    pass


class AnalyzePromptResponse(ScanPromptResponse):
    sanitized_prompt: str = Field(title="Sanitized prompt")


class ScanOutputRequest(BaseModel):
    prompt: str = Field(title="Prompt")
    output: str = Field(title="Model output")
    scanners_suppress: List[str] = Field(title="Scanners to suppress", default=[])


class ScanOutputResponse(BaseModel):
    suppress_ignored: List[str] = Field(
        title="Scanners named in scanners_suppress that cannot be switched off (they ran)",
        default_factory=list,
    )
    is_valid: bool = Field(title="Whether the output may be shown (when cleaned: the cleaned text)")
    scanners: Dict[str, float] = Field(title="Risk scores of individual scanners")
    state: str = Field(
        title="allowed, cleaned (private data blanked: show sanitized_output) or blocked",
        default="allowed",
    )
    sanitized_output: Optional[str] = Field(
        title="Cleaned output (set when state is cleaned)", default=None
    )


class AnalyzeOutputRequest(ScanOutputRequest):
    pass


class AnalyzeOutputResponse(ScanOutputResponse):
    sanitized_output: str = Field(title="Sanitized output (always show this, not the original)")


class CheckActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo like "arguments" gets a clear 422

    tool: str = Field(title="Tool name the agent wants to call")
    args: Dict[str, Any] = Field(title="Tool arguments", default_factory=dict)
    helper_id: Optional[str] = Field(
        title="AI assistant whose assistant rules applies (none = base policy only)",
        default=None,
        max_length=64,
    )
    session_id: Optional[str] = Field(
        title="Assistant session (needed when the assistant rules reads customer data)",
        default=None,
        pattern=r"^[A-Za-z0-9_.:@-]{1,128}$",
    )
    customer_id: Optional[str] = Field(
        title="Customer whose data a reading action reads",
        default=None,
        pattern=r"^[A-Za-z0-9_.:@-]{1,128}$",
    )
    customer_contact: Optional[str] = Field(
        title="That customer's own email address or phone number (+ and country code), "
        "from your own records (never from the AI)",
        default=None,
        max_length=254,
        pattern=r"^([A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){1,10}"
        r"|[+0-9][0-9 ().-]{7,31})$",
    )
    approval_id: Optional[str] = Field(
        title="Ask again for an action that was waiting, after a person said yes",
        default=None,
        pattern=r"^ap_[A-Za-z0-9_-]{16,64}$",
    )


class CheckActionResponse(BaseModel):
    allowed: bool = Field(title="Whether the action may run")
    reason: str = Field(title="Plain-English reason")
    rule: str = Field(title="Rule that decided")
    risk: float = Field(title="Risk score 0..1")
    tool: str = Field(title="Tool name")
    state: str = Field(
        title="allowed, blocked, or waiting (for a person's YES; ask again with approval_id)",
        default="allowed",
    )
    approval_id: Optional[str] = Field(
        title="Set when state is waiting, or blocked by 'only my links' (a person may allow it "
        "once): send it with the same action once a person said yes",
        default=None,
    )


class ApprovalAnswerRequest(BaseModel):
    answer: str = Field(title="yes or no", pattern=r"^(yes|no)$")


class SiteRequest(BaseModel):
    host: str = Field(title="Website name, like shop.example", min_length=1, max_length=300)
    move_from_blocked: StrictBool = Field(
        title="Trust: the website is on the blocked list; move it to the trusted list in one "
        "step (it stays blocked until the move is active, after 24 hours)",
        default=False,
    )


class OwnerPasswordRequest(BaseModel):
    """Owner, Dec 7: with the admin key, a looser trust change also needs the dashboard
    owner's password. Typed Any on purpose: a wrong type is refused by the route without
    echoing what was sent."""

    owner_password: Any = Field(
        title="The dashboard owner's password (needed with the admin key; never stored or logged)",
        default=None,
        repr=False,
    )


class SiteTrustRequest(SiteRequest, OwnerPasswordRequest):
    pass


class PayeeRequest(BaseModel):
    account: str = Field(
        title="Bank account (IBAN), account number or payee id", min_length=1, max_length=100
    )
    name: str = Field(title="Supplier name (optional)", default="", max_length=200)


class PayeeTrustRequest(PayeeRequest, OwnerPasswordRequest):
    pass


class PayeeRemoveRequest(BaseModel):
    payee_id: str = Field(title="The payee's id (py_...)", min_length=1, max_length=64)


class AllowOnceRequest(BaseModel):
    are_you_sure: StrictBool = Field(title="Must be true: the one action may then go ahead once")


class TrustHeldRequest(OwnerPasswordRequest):
    move_from_blocked: StrictBool = Field(
        title="The website is on the blocked list: move it to the trusted list in one step",
        default=False,
    )
