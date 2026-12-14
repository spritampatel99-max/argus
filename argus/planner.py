#!/usr/bin/env python3
"""
Planner/Executor loop.

The planner is a deterministic rule engine with skill plug-ins (the same
planner -> dispatch -> execute -> observe -> recover shape used by the
J.A.R.V.I.S-style architectures). Each skill is a small state machine:

    propose(ctx) -> optional action proposal
    observe(ctx, result) -> update the blackboard
    done(ctx) -> bool

The loop runs skills in priority order, executes exactly one proposed action
per step, records everything in memory + evidence, and recovers from failures
by letting skills inspect result.status.
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .evidence import EvidenceStore
from .memory import Memory
from .protocol import Result
from .registry import ToolRegistry
from .tasktree import TaskTree
from .validator import Validator

log = logging.getLogger(__name__)


@dataclass
class Context:
    goal: str
    target: str
    memory: Memory
    store: EvidenceStore
    registry: ToolRegistry
    approved: bool = False
    facts: Dict[str, Any] = field(default_factory=dict)
    history: List[Result] = field(default_factory=list)
    skill_steps: Dict[str, int] = field(default_factory=dict)
    recoveries: List[Dict[str, Any]] = field(default_factory=list)
    task_tree: TaskTree = field(default_factory=TaskTree)
    validator: Validator = field(default_factory=Validator)
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def fact(self, key: str, default: Any = None) -> Any:
        return self.facts.get(key, default)

    def set_fact(self, key: str, value: Any, source: str = "") -> None:
        self.facts[key] = value
        self.memory.set_fact(key, value, target=self.target, source=source)


class Skill:
    name = "skill"
    description = ""
    max_steps = 10

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        """Return {'tool': str, 'target': str, 'params': dict} or None."""
        return None

    def observe(self, ctx: Context, result: Result) -> None:
        pass

    def done(self, ctx: Context) -> bool:
        return False


class Planner:
    def __init__(self, ctx: Context, skills: List[Skill], max_steps: int = 50, on_step=None, recovery=None):
        self.ctx = ctx
        self.skills = skills
        self.max_steps = max_steps
        self.on_step = on_step
        self.recovery = recovery
        self._dispatches = 0

    def _dispatch(self, tool: str, target: Any, params: Any) -> Result:
        """Dispatch once, counting it and turning crashes into Results.

        Recovery/install retries are real tool executions, so they must count
        against max_steps: previously a retry loop could exceed the budget.
        A raising handler must not abort the whole run (task tree was left
        ``active`` and the run record never finished).
        """
        self._dispatches += 1
        try:
            return self.ctx.registry.dispatch(tool, target=str(target), params=params or {})
        except Exception as exc:  # noqa: BLE001 - a skill/tool bug is a failed step
            log.exception("dispatch of %s raised", tool)
            return Result(task_id="", status="failed", summary=f"{tool} raised: {exc}"[:500])

    def _step(self, skill: Skill, proposal: Dict[str, Any]) -> Result:
        ctx = self.ctx
        ctx.skill_steps[skill.name] = ctx.skill_steps.get(skill.name, 0) + 1
        step_no = ctx.skill_steps[skill.name]
        node_id = f"{skill.name}#{step_no}"
        ctx.task_tree.add(skill.name, skill.description or skill.name)
        ctx.task_tree.add(node_id, f"{proposal['tool']} -> {proposal.get('target', ctx.target)}", parent=skill.name)
        ctx.task_tree.set_status(node_id, "active")
        result = self._dispatch(
            proposal["tool"],
            proposal.get("target", ctx.target),
            proposal.get("params", {}),
        )

        # Self-healing: diagnose the failure, apply a remedy, retry once.
        if result.status not in ("success", "needs_approval") and self.recovery is not None:
            diag = self.recovery.diagnose(proposal, result)
            if diag is not None:
                retry: Optional[Result] = None
                if diag.install_package and ctx.approved and "install_tool" in ctx.registry.names():
                    install = self._dispatch("install_tool", ctx.target, {"package": diag.install_package})
                    ctx.history.append(install)
                    if install.status == "success":
                        retry = self._dispatch(proposal["tool"], proposal.get("target", ctx.target), proposal.get("params", {}))
                elif diag.retry_proposal:
                    retry = self._dispatch(
                        diag.retry_proposal["tool"],
                        diag.retry_proposal.get("target", ctx.target),
                        diag.retry_proposal.get("params", {}),
                    )
                if retry is not None:
                    self.recovery.learn(diag, retry.status == "success")
                    ctx.recoveries.append(
                        {"tool": proposal["tool"], "reason": diag.reason, "remedy": diag.remedy, "retry_status": retry.status}
                    )
                    ctx.task_tree.set_status(node_id, "solved" if retry.status == "success" else "blocked", f"recovered via {diag.remedy}")
                    result = retry
                else:
                    self.recovery.learn(diag, False)
                    ctx.task_tree.set_status(node_id, "blocked", f"{diag.reason}: {diag.remedy}")

        ctx.history.append(result)
        if result.status == "success":
            ctx.task_tree.set_status(node_id, "solved")
        elif result.status == "needs_approval":
            ctx.task_tree.set_status(node_id, "blocked", "approval required")
        else:
            ctx.task_tree.set_status(node_id, "blocked", result.summary[:200])
        try:
            skill.observe(ctx, result)
        except Exception:  # noqa: BLE001 - buggy skill must not abort the run
            log.exception("skill %s observe() raised", skill.name)
        ctx.memory.set_fact(
            f"last_result:{skill.name}",
            {"tool": proposal["tool"], "status": result.status, "summary": result.summary[:500]},
            target=ctx.target,
            source=skill.name,
        )
        if self.on_step:
            try:
                self.on_step(skill, proposal, result)
            except Exception:  # noqa: BLE001 - display callbacks never kill a run
                log.exception("on_step callback raised")
        return result

    @staticmethod
    def _valid_proposal(proposal: Any) -> bool:
        return (
            isinstance(proposal, dict)
            and isinstance(proposal.get("tool"), str)
            and bool(proposal["tool"].strip())
            and not proposal["tool"].startswith("-")
            and (proposal.get("params") is None or isinstance(proposal.get("params"), dict))
        )

    def run(self) -> Dict[str, Any]:
        ctx = self.ctx
        self._dispatches = 0
        ctx.memory.start_run(ctx.run_id, ctx.goal, ctx.target)
        steps = 0
        status = "completed"
        while steps < self.max_steps:
            progressed = False
            for skill in self.skills:
                try:
                    if skill.done(ctx):
                        continue
                except Exception:  # noqa: BLE001
                    log.exception("skill %s done() raised; skipping", skill.name)
                    continue
                if ctx.skill_steps.get(skill.name, 0) >= getattr(skill, "max_steps", 10):
                    continue
                try:
                    proposal = skill.propose(ctx)
                except Exception:  # noqa: BLE001
                    log.exception("skill %s propose() raised; skipping", skill.name)
                    continue
                if not proposal:
                    continue
                if not self._valid_proposal(proposal):
                    # Counted as a step so a malformed-proposal loop terminates.
                    ctx.skill_steps[skill.name] = ctx.skill_steps.get(skill.name, 0) + 1
                    log.warning("skill %s returned malformed proposal %r", skill.name, str(proposal)[:200])
                    continue
                before = self._dispatches
                result = self._step(skill, proposal)
                steps += max(1, self._dispatches - before)
                progressed = True
                if result.status == "needs_approval":
                    status = "needs_approval"
                    ctx.memory.finish_run(ctx.run_id, status, f"Approval needed at step {steps}: {result.summary}")
                    return {"run_id": ctx.run_id, "status": status, "steps": steps, "reason": result.summary, "facts": ctx.facts}
                break
            if not progressed:
                break
        else:
            status = "max_steps"

        # Persist a canonical solve when the run produced flags.
        flags = ctx.facts.get("flags") or ([ctx.facts["flag"]] if ctx.facts.get("flag") else [])
        if flags:
            ctx.memory.save_solve(
                target=ctx.target,
                goal=ctx.goal,
                summary=f"{status}: flags {flags}",
                facts=ctx.facts,
            )

        summary = f"{steps} steps; facts: " + ", ".join(sorted(ctx.facts)) if ctx.facts else f"{steps} steps; no facts"
        ctx.memory.finish_run(ctx.run_id, status, summary)
        return {
            "run_id": ctx.run_id,
            "status": status,
            "steps": steps,
            "summary": summary,
            "facts": ctx.facts,
            "task_tree": ctx.task_tree.summary(),
            "validation": ctx.validator.summary(),
        }
