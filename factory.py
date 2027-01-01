"""Day 5–6 demo. Run with python factory.py or opt in with --model NAME."""

import argparse
import os
from pathlib import Path
from uuid import uuid4

from deepagents import create_deep_agent
from deepagents.middleware.filesystem import FilesystemPermission
from dotenv import dotenv_values
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

import knowledge
import scoring
from client import agent_tools
from common import AuditLog, digest

MODEL_CREDENTIAL = "credential://openai"

STARTER = "def unique(values):\n    raise NotImplementedError\n"
PLAN = "Build a new list from ordered dictionary keys. Check empty, repeated and negative values, order and input preservation."
SOLUTION = "def unique(values):\n    return list(dict.fromkeys(values))\n"


def resolve_credential(reference):
    if reference != MODEL_CREDENTIAL:
        raise ValueError("Unknown credential reference")
    key = os.getenv("OPENAI_API_KEY") or dotenv_values(
        Path(__file__).with_name(".env")
    ).get("OPENAI_API_KEY")
    if not key:
        raise ValueError("Set OPENAI_API_KEY for live inference")
    return key


class Audit(AuditLog, BaseCallbackHandler):
    raise_error = True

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


def run(model=None, root=Path("runs"), *, state=knowledge.STATE):
    directory = root / uuid4().hex
    directory.mkdir(parents=True)
    source = directory / "solution.py"
    source.write_text(STARTER)
    audit = Audit(directory)
    audit.record("start", model=getattr(model, "model_name", "replay"))
    print("Run directory", directory)

    def invoke(role, prompt, replies):
        audit.role = role
        prompt = knowledge.context(bundle, index, role, audit) + "\n" + prompt
        audit.record("agent_start")
        with agent_tools(role, directory) as tools:
            agent = create_deep_agent(
                model=model or Replay(messages=iter(replies)),
                name=role,
                tools=tools,
                permissions=[
                    FilesystemPermission(
                        operations=["write"], paths=["/**"], mode="deny"
                    )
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
        bundle = knowledge.load()
        index = knowledge.collection(state)
        plan = invoke(
            "planner",
            "Return a plan and acceptance criteria only.",
            [call("read_solution"), PLAN],
        )
        if not plan:
            raise ValueError("Planner produced no plan")
        (directory / "plan.md").write_text(plan + "\n")
        invoke(
            "coder",
            f"Plan: {plan}\nUse save_solution, then run_tests. Fix failures.",
            [
                call("read_solution"),
                call("save_solution", code=SOLUTION),
                call("run_tests"),
                "Done",
            ],
        )
        audit.role = "factory"
        knowledge.context(bundle, index, "benchmark", audit)
        passed = scoring.evaluate(directory, state, bundle, audit)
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

        model = ChatOpenAI(
            api_key=resolve_credential(MODEL_CREDENTIAL),
            model=args.model,
            timeout=45,
            max_retries=1,
        )
    success = run(model)
    print("PASS" if success else "FAIL")
    raise SystemExit(0 if success else 1)
