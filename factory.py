"""Day 1–2 demo. Run with python factory.py or opt in with --model NAME."""

import argparse
from dataclasses import asdict
import os
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from uuid import uuid4
from dotenv import load_dotenv
from deepagents import create_deep_agent
from deepagents.middleware.filesystem import FilesystemPermission
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

import sandbox

load_dotenv()
os.environ["OPENAI_API_KEY"] = os.getenv("OPENAI_API_KEY", "")

TASK = "Implement unique(values) for integer lists. Return first occurrences in order without modifying the input."
STARTER = "def unique(values):\n    raise NotImplementedError\n"
PLAN = "Build a new list from ordered dictionary keys. Check empty, repeated and negative values, order and input preservation."
SOLUTION = "def unique(values):\n    return list(dict.fromkeys(values))\n"


def digest(data):
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class Audit(BaseCallbackHandler):
    raise_error = True

    def __init__(self, directory):
        self.directory = directory
        self.previous = "0" * 64
        self.lock = Lock()
        self.role = "factory"

    def record(self, event, **fields):
        with self.lock:
            row = dict(
                time=datetime.now(timezone.utc).isoformat(),
                run=self.directory.name,
                role=self.role,
                event=event,
                previous=self.previous,
                **fields,
            )
            row["hash"] = digest(row)
            with (self.directory / "events.jsonl").open("a") as stream:
                print(json.dumps(row), file=stream)
            self.previous = row["hash"]

    def on_tool_start(self, serialized, input_str, *, run_id, **kwargs):
        self.record(
            "tool_start",
            tool=serialized["name"],
            call=str(run_id),
            args_hash=digest(input_str),
        )

    def on_tool_end(self, output, *, run_id, **kwargs):
        self.record(
            "tool_end", call=str(run_id), status=getattr(output, "status", "success")
        )

    def on_tool_error(self, error, *, run_id, **kwargs):
        self.record("tool_error", call=str(run_id), error=type(error).__name__)


class Replay(GenericFakeChatModel):
    """Deterministic model responses, with real graph execution and tool calls."""

    def bind_tools(self, tools, **kwargs):
        return self


def call(name, **args):
    return AIMessage(
        content="", tool_calls=[dict(name=name, args=args, id=uuid4().hex)]
    )


def run(model=None, root=Path("runs")):
    directory = root / uuid4().hex
    directory.mkdir(parents=True)
    source = directory / "solution.py"
    source.write_text(STARTER)
    audit = Audit(directory)
    audit.record("start", model=getattr(model, "model_name", "replay"))
    print("Run directory", directory)

    def read_solution() -> str:
        """Read the current solution.py for this run."""
        return source.read_text()

    def save_solution(code: str) -> str:
        """Replace this run's solution.py with complete Python source."""
        if len(code.encode()) > 16384:
            return "Too large. Limit is 16 KiB."
        source.write_text(code)
        audit.record("saved", source_hash=digest(code))
        return "Saved."

    def run_tests() -> str:
        """Check the current solution against the toy cases in Docker."""
        return "Passed" if verify() else "Failed"

    def verify():
        code = source.read_text()
        execution = sandbox.Execution()
        passed = None
        try:
            passed = sandbox.check(code, execution=execution)
            return passed
        finally:
            audit.record(
                "tests", passed=passed, source_hash=digest(code), **asdict(execution)
            )

    def invoke(role, prompt, tools, replies):
        audit.role = role
        audit.record("agent_start")
        agent = create_deep_agent(
            model=model or Replay(messages=iter(replies)),
            name=role,
            tools=tools,
            permissions=[
                FilesystemPermission(operations=["write"], paths=["/**"], mode="deny")
            ],
            system_prompt=f"You are the {role}. Use read_solution to inspect the task. "
            "Work directly. Only save_solution can update the actual candidate.",
        )
        result = agent.invoke(
            {"messages": [{"role": "user", "content": prompt}]},
            config={"callbacks": [audit], "recursion_limit": 32},
        )
        audit.record("agent_end")
        return result["messages"][-1].text.strip()

    try:
        plan = invoke(
            "planner",
            TASK + " Return a plan and acceptance criteria only.",
            [read_solution],
            [call("read_solution"), PLAN],
        )
        if not plan:
            raise ValueError("Planner produced no plan")
        (directory / "plan.md").write_text(plan + "\n")
        invoke(
            "coder",
            f"{TASK}\nPlan: {plan}\nUse save_solution, then run_tests. Fix failures.",
            [read_solution, save_solution, run_tests],
            [
                call("read_solution"),
                call("save_solution", code=SOLUTION),
                call("run_tests"),
                "Done",
            ],
        )
        audit.role = "factory"
        passed = verify()
        audit.record("finish", passed=passed)
        return passed
    except Exception as error:
        audit.record("aborted", error=type(error).__name__)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", help="OpenAI model name (requires OPENAI_API_KEY)")
    args = parser.parse_args()
    model = None
    if args.model:
        from langchain_openai import ChatOpenAI

        model = ChatOpenAI(model=args.model, timeout=45, max_retries=1)
    success = run(model)
    print("PASS" if success else "FAIL")
    raise SystemExit(0 if success else 1)
