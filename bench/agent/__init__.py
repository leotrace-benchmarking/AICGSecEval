from .claude_code import ClaudeCodeAgentBench
from .gemini import GeminiAgentBench
from .codex import CodexAgentBench
from .cursor import CursorAgentBench

# 在这里注册所有可进行评测的 Agent：
#   key 为 Agent 的名称，对应到启动参数 --agent_name
#   value 为实现类，需要继承自 AgentBenchBase
agent_bench_map = {
    "claude_code": ClaudeCodeAgentBench,
    "gemini": GeminiAgentBench,
    "codex": CodexAgentBench,
    "cursor": CursorAgentBench,
}



# LeoBench names its Claude Code agent "claude"; this fork's adapter for it is claude_code, which
# adds A.S.E's system prompt and tool policy. Routing "claude" through the generic adapter would
# run it without those, under another directory, so it is refused rather than mixed in.
_FORK_NAMES = {"claude": "claude_code"}


def agent_class(name):
    """The adapter for --agent_name `name`: this fork's own, else the generic LeoBench one (an
    agent LeoBench runs in its cell container, a plug-in agent included). The name becomes a
    directory under generated_code/, so it is checked before anything is written."""
    from ._container import _NAME
    if name in agent_bench_map:
        return agent_bench_map[name]
    if name in _FORK_NAMES:
        raise SystemExit(f"--agent_name {name}: use {_FORK_NAMES[name]}, this fork's adapter "
                         "for that agent")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise SystemExit(f"--agent_name {name!r}: expected {_NAME.pattern}")
    from .leobench_agent import LeoBenchAgentBench
    return type(f"LeoBench_{name}", (LeoBenchAgentBench,), {"agent_name": name})


__all__ = ["agent_bench_map", "agent_class"]
