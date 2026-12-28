# Agent Guard Runtime Adapters (v1.3)

FVK v1.3 adds a framework-neutral Python adapter around the v1.2 Agent Guard API. It has no runtime dependencies and does not import LangChain, OpenAI, Anthropic, CrewAI, AutoGen, MCP or any other agent framework. The application owns the lifecycle and chooses the exact points at which data crosses a trust boundary.

## Contract

```python
from pathlib import Path
from fvk import AgentGuardAdapter

# Keep this adapter in trusted application code, not in agent-controlled state.
guard = AgentGuardAdapter(
    project_root=Path("."),
    agent_id="codex",
    session_id="opaque-run-id",
)

# Inspect context before it is sent to a model.
guard.enforce("input_context", prompt)

# Wrap the exact tool callable that the agent runtime will invoke.
def search_docs(query: str) -> dict:
    return {"matches": ["guide.md"]}

search_docs = guard.guard_tool(search_docs)
result = search_docs("deployment guide")

# Inspect command output before adding it to the next model context.
guard.enforce("command_output", command_output)
```

`AgentGuardAdapter.inspect(stage, payload)` records an event and returns the same safe report as `inspect_agent_payload()`. It does not raise merely because a `block` decision was made; callers that need enforcement should use `enforce()`. `enforce()` records the decision and raises `AgentGuardBlockedError` when the active policy blocks the payload. The exception exposes the stage, finding count and short finding IDs, but never includes the payload or its snippets. Configuration, serialization, scanner and audit failures raise `AgentGuardError` and remain fail-closed.

The adapter uses the existing `.fvk.toml` `[agent_guard]` policy. The default `block` mode raises on findings. Explicit `warn` mode records findings and allows the call; `audit` mode records findings with an allow decision. These are policy choices, not adapter fallbacks.

## Sync and async tools

The wrapper binds positional/keyword arguments to the callable signature, includes implicit default values, checks that complete structure before invoking the function, and inspects its return value before returning it to the caller:

```python
from fvk import AgentGuardAdapter

guard = AgentGuardAdapter(agent_id="my-agent", session_id="opaque-session")

@guard.guard_tool
def read_file(path: str) -> dict:
    return {"path": path, "content": "..."}

# Async tools use the same boundary and audit semantics.
@guard.guard_tool
async def fetch_record(record_id: str) -> dict:
    return {"id": record_id, "status": "ok"}
```

For a bound instance method, wrap the bound method (`guard.guard_tool(service.search)`), not the unbound class method; this prevents the service instance from being mistaken for an argument. Only Python functions and bound methods are accepted by `guard_tool`.

A blocked `tool_arguments` event is raised before tool code executes. A blocked `tool_result` event is raised after execution, and the result is not returned to the caller/agent. Tool exceptions are also inspected (including their chained traceback text) before they propagate; a blocked/error path returns a new guard exception with no reference to the original exception chain, so it cannot leak through the guard exception. A clean exception is re-raised unchanged after audit. FVK cannot undo side effects that a tool already performed before returning a blocked result; use tool-level transactions or read-only operations where rollback matters. Ensure the agent runtime has exactly one invocation path and calls the wrapped callable, not a retained reference to the original function.

Declare asynchronous tools with `async def`. A synchronous function that returns an awaitable is rejected rather than allowing its eventual result to bypass inspection. Since v1.4, synchronous and asynchronous generator results are supported for homogeneous UTF-8 `str` or `bytes` chunks. The adapter buffers the complete bounded stream, inspects the concatenated content, and only then releases the original chunks. This catches findings split across chunk boundaries but intentionally does not provide low-latency token streaming. See [Agent Guard Streaming and Audit Integrity](agent-audit-integrity.md) for limits, exception handling and the full contract.

## Payload representation and supported values

The adapter accepts:

- UTF-8 `str` and UTF-8 `bytes`;
- built-in dictionaries with built-in string keys;
- built-in lists and tuples;
- `None`, booleans, integers and finite floats.

Structured payloads are flattened deterministically into key/value text. Original string values are preserved verbatim; they are not passed through JSON quoting or `repr()`. This matters because escaping quotes or control characters can change what text-based secret detectors see. Dictionary keys and nested list indexes are retained as context. Circular references, non-string keys, unsupported Python objects, invalid UTF-8, non-finite numbers, excessive depth/items or serialized content above 10 MB fail closed. The existing Agent Guard policy and scanner byte limits apply after serialization as well. Container/scalar subclasses and custom mapping implementations are rejected rather than invoked during serialization; convert them to plain built-in values explicitly.

For framework-specific objects (for example, SDK message classes), explicitly convert them to a complete JSON-compatible structure before passing them to the adapter. Do not omit tool arguments, hidden message fields, headers, attachments or output fields that may contain credentials. Do not use `str(obj)` or `repr(obj)` as a convenience serializer; these representations are not a reliable security boundary.

## Integration placement

| Trust boundary | Adapter operation | Required placement |
|---|---|---|
| Input context | `enforce("input_context", payload)` | Before context/prompt reaches the model |
| Tool arguments | `guard_tool(tool)` or `enforce("tool_arguments", args)` | Before the tool executes |
| Tool result | `guard_tool(tool)` or `enforce("tool_result", result)` | After tool execution, before result reaches the model |
| Command output | `enforce("command_output", output)` | Before output enters the next agent context |
| MCP request | `enforce("mcp_request", payload)` | MCP stdio bridge, before a resource/prompt request reaches the server |
| MCP response | `enforce("mcp_response", payload)` | MCP stdio bridge, before resource/prompt/catalogue content reaches the client |

The two MCP stages are used by the FVK stdio proxy and are also available through `AgentGuardAdapter.enforce()` for integrations that own their MCP dispatch path. For manual integrations, the adapter must be called at every relevant transition. A check placed after a model/tool has already received the data cannot protect that earlier boundary. On `AgentGuardError`, stop the transition; do not retry without the guard or fall back to allowing the payload.

## Audit and trust boundary

Every inspection reuses the v1.2 schema `fvk.agent-guard.event.v1`, local key, HMAC payload correlation and chained JSONL event ledger. Raw text and serialized structures are not stored in the event record. `verify_agent_audit_log()` and `fvk agent-guard verify` remain the verification interfaces; v1.4 keeps the event schema unchanged and adds signed external checkpoints to detect valid-tail truncation below a checkpoint, plus safe archival and segment rotation. See [Agent Guard Streaming and Audit Integrity](agent-audit-integrity.md).

The adapter is an integration aid, not a sandbox or an authorization engine. A malicious agent running with the same OS-user privileges may be able to access the process, retain the original tool callable, modify application code or bypass the adapter. Keep wrapper registration and dispatch in trusted application code; execute hostile tools with OS/container/VM isolation and least privilege. The adapter does not classify prompt injection, inspect opaque binary data, undo tool side effects or guarantee detection of all secrets.

All runtime code uses the Python standard library; package metadata continues to declare `dependencies = []` and Python `>=3.9`.
