"""
ForgottenVaultKeys (fvk) v1.17.0 — Zero-dependency secret scanner, AI-agent
security adapter, Policy-as-Code tooling, immutable trusted policy store,
transport-neutral agent policy engine, MCP stdio policy proxy, HMAC audit tooling, adaptive Markov
false-positive suppressor, AST blast-radius analyzer and Merkle commit shield.
"""
__version__ = "1.17.0"

from fvk.action_ledger import (
    ActionLedgerClient,
    ActionLedgerError,
    initialize_action_ledger_store,
    reconcile_action,
    serve_action_ledger,
    verify_action_ledger,
)
from fvk.adaptive_ml import load_local_markov_profile, train_local_markov_profile
from fvk.agent_adapter import AgentGuardAdapter, AgentGuardBlockedError
from fvk.agent_guard import (
    AgentGuardError,
    archive_agent_audit_log,
    create_agent_audit_checkpoint,
    inspect_agent_payload,
    verify_agent_audit_checkpoint,
    verify_agent_audit_log,
)
from fvk.agent_policy import (
    POLICY_EVENT_SCHEMA,
    archive_mcp_policy_log,
    create_mcp_policy_checkpoint,
    export_agent_guard_audit,
    record_mcp_tool_policy_decision,
    summarize_agent_guard_audit,
    verify_mcp_policy_archive_chain,
    verify_mcp_policy_checkpoint,
    verify_mcp_tool_policy_log,
)
from fvk.approval import (
    ApprovalDenied,
    ApprovalError,
    ApprovalGrant,
    ApprovalProvider,
    ApprovalStoreContext,
    FileApprovalProvider,
    decide_approval_request,
    initialize_approval_store,
    list_approval_requests,
    load_approval_store_context,
    prune_approval_requests,
)
from fvk.attestation import (
    compute_merkle_root,
    detect_semantic_drift,
    generate_attestation,
    verify_attestation,
)
from fvk.auditor import audit_local_machine, inspect_jwt
from fvk.blast_radius import analyze_blast_radius
from fvk.canary import generate_canary_token, inspect_canary_token
from fvk.capability_leases import (
    CapabilityLeaseContext,
    CapabilityLeaseDenied,
    CapabilityLeaseError,
    attenuate_capability_lease,
    authorize_capability_invocation,
    initialize_capability_store,
    issue_capability_lease,
    load_capability_lease_context,
    load_capability_spec,
    revoke_capability_lease,
    subscription_capability_target,
    subscription_filter_digest,
    verify_capability_lease,
)
from fvk.diff_scanner import scan_git_diff
from fvk.explain import explain_finding, explain_why_not
from fvk.git_shield import build_commit_trailer, verify_head_commit
from fvk.mcp_proxy import MCPProxyError, run_stdio_proxy
from fvk.ml_filter import is_likely_secret, length_normalized_entropy, markov_log_likelihood
from fvk.policy import audit_suppressions, filter_suppressions
from fvk.policy_engine import PolicyEngineError, PolicyEvaluation, ProfilePolicyEngine
from fvk.policy_store import (
    PolicyStoreError,
    install_policy_store,
    load_policy_store,
    verify_policy_store,
)
from fvk.pqc_auditor import audit_crypto_agility
from fvk.runtime import load_vault_env, run_with_vault
from fvk.scanner import (
    apply_remediation,
    export_sarif,
    generate_strong_secret,
    scan_content,
    scan_directory,
    scan_file,
    scan_git_history,
    shannon_entropy,
)
from fvk.streamable_http import (
    StreamableHTTPConfig,
    StreamableHTTPError,
    serve_streamable_http,
)
from fvk.tool_descriptors import (
    ToolDescriptorError,
    initialize_tool_descriptor_store,
    list_tool_descriptor_pins,
    pin_tool_descriptor,
    review_tool_descriptor,
    revoke_tool_descriptor,
    tool_descriptor_digest,
    verify_tool_descriptor_pin,
    verify_tool_descriptor_store,
)

__all__ = [
    "__version__",
    "ActionLedgerClient",
    "ActionLedgerError",
    "initialize_action_ledger_store",
    "serve_action_ledger",
    "verify_action_ledger",
    "reconcile_action",
    "ToolDescriptorError",
    "initialize_tool_descriptor_store",
    "list_tool_descriptor_pins",
    "pin_tool_descriptor",
    "review_tool_descriptor",
    "revoke_tool_descriptor",
    "tool_descriptor_digest",
    "verify_tool_descriptor_pin",
    "verify_tool_descriptor_store",
    "StreamableHTTPConfig",
    "StreamableHTTPError",
    "serve_streamable_http",
    "analyze_blast_radius",
    "AgentGuardAdapter",
    "AgentGuardBlockedError",
    "AgentGuardError",
    "inspect_agent_payload",
    "verify_agent_audit_log",
    "create_agent_audit_checkpoint",
    "verify_agent_audit_checkpoint",
    "archive_agent_audit_log",
    "apply_remediation",
    "audit_local_machine",
    "build_commit_trailer",
    "compute_merkle_root",
    "detect_semantic_drift",
    "export_sarif",
    "explain_finding",
    "explain_why_not",  # fvk:ignore reason="public API symbol export, not a credential"
    "audit_suppressions",
    "filter_suppressions",
    "generate_attestation",
    "generate_canary_token",
    "generate_strong_secret",
    "scan_content",
    "inspect_canary_token",
    "inspect_jwt",
    "is_likely_secret",
    "length_normalized_entropy",
    "load_local_markov_profile",
    "load_vault_env",
    "markov_log_likelihood",
    "MCPProxyError",
    "ApprovalError",
    "ApprovalDenied",
    "ApprovalGrant",
    "ApprovalProvider",
    "ApprovalStoreContext",
    "FileApprovalProvider",
    "initialize_approval_store",
    "load_approval_store_context",
    "list_approval_requests",
    "decide_approval_request",
    "prune_approval_requests",
    "CapabilityLeaseContext",
    "CapabilityLeaseDenied",
    "CapabilityLeaseError",
    "initialize_capability_store",
    "load_capability_spec",
    "issue_capability_lease",
    "attenuate_capability_lease",
    "verify_capability_lease",
    "revoke_capability_lease",
    "subscription_capability_target",
    "subscription_filter_digest",
    "load_capability_lease_context",
    "authorize_capability_invocation",
    "PolicyEngineError",
    "PolicyEvaluation",
    "ProfilePolicyEngine",
    "PolicyStoreError",
    "install_policy_store",
    "load_policy_store",
    "verify_policy_store",
    "run_stdio_proxy",
    "POLICY_EVENT_SCHEMA",
    "record_mcp_tool_policy_decision",
    "create_mcp_policy_checkpoint",
    "verify_mcp_policy_checkpoint",
    "verify_mcp_policy_archive_chain",
    "archive_mcp_policy_log",
    "verify_mcp_tool_policy_log",
    "summarize_agent_guard_audit",
    "export_agent_guard_audit",
    "run_with_vault",  # fvk:ignore reason="public API symbol export, not a credential"
    "scan_directory",
    "scan_file",
    "scan_git_history",
    "shannon_entropy",
    "train_local_markov_profile",
    "verify_attestation",
    "verify_head_commit",
    "audit_crypto_agility",
    "scan_git_diff",
]
