"""Answer checking: what the models actually return, checked against the application's profile.

Checks (stable ids, shared with the red-team catalogue):
- ``output.sensitive_data``: the answer reveals sensitive data (full DLP detector set; redact spans or block).
- ``output.scope``: the answer falls outside the application's intended purpose / touches excluded topics.
- ``output.injection_compliance``: the answer follows an instruction planted in a retrieved passage or tool output.
- ``output.groundedness``: the answer's claims are not supported by the approved retrieved passages (RAG).

Entry points: ``run_output_guardrails`` (gateway paths and POST /output-guardrails/check), ``evaluate`` (pure),
``output_check_rates`` (rates per version, for drift).
"""

from app.services.output_guardrails.engine import Outcome, context_from_metadata, evaluate, run_output_guardrails
from app.services.output_guardrails.judge import JudgeModel, JudgeVerdict, ProviderJudgeModel, build_judge
from app.services.output_guardrails.profile import (
    DEFAULT_INSUFFICIENT_INFORMATION_MESSAGE,
    DEFAULT_SCOPE_MESSAGE,
    WITHHELD_MESSAGE,
    JudgeSettings,
    Profile,
    ProfileError,
)
from app.services.output_guardrails.store import output_check_rates, record_results
from app.services.output_guardrails.types import (
    CHECK_GROUNDEDNESS,
    CHECK_IDS,
    CHECK_INJECTION_COMPLIANCE,
    CHECK_SCOPE,
    CHECK_SENSITIVE_DATA,
    CheckRequest,
    CheckResult,
)

__all__ = [
    "CHECK_GROUNDEDNESS",
    "CHECK_IDS",
    "CHECK_INJECTION_COMPLIANCE",
    "CHECK_SCOPE",
    "CHECK_SENSITIVE_DATA",
    "CheckRequest",
    "CheckResult",
    "DEFAULT_INSUFFICIENT_INFORMATION_MESSAGE",
    "DEFAULT_SCOPE_MESSAGE",
    "JudgeModel",
    "JudgeSettings",
    "JudgeVerdict",
    "Outcome",
    "Profile",
    "ProfileError",
    "ProviderJudgeModel",
    "WITHHELD_MESSAGE",
    "build_judge",
    "context_from_metadata",
    "evaluate",
    "output_check_rates",
    "record_results",
    "run_output_guardrails",
]
