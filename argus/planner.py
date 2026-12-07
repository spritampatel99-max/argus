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

import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .evidence import EvidenceStore
from .memory import Memory
from .protocol import Result
from .registry import ToolRegistry
from .tasktree import TaskTree
from .validator import Validator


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

    def _step(self, skill: Skill, proposal: Dict[str, Any]) -> Result:
        ctx = self.ctx
        ctx.skill_steps[skill.name] = ctx.skill_steps.get(skill.name, 0) + 1
        step_no = ctx.skill_steps[skill.name]
        node_id = f"{skill.name}#{step_no}"
        ctx.task_tree.add(skill.name, skill.description or skill.name)
        ctx.task_tree.add(node_id, f"{proposal['tool']} -> {proposal.get('target', ctx.target)}", parent=skill.name)
        ctx.task_tree.set_status(node_id, "active")
        result = ctx.registry.dispatch(
            proposal["tool"],
            target=proposal.get("target", ctx.target),
            params=proposal.get("params", {}),
        )

        # Self-healing: diagnose the failure, apply a remedy, retry once.
        if result.status not in ("success", "needs_approval") and self.recovery is not None:
            diag = self.recovery.diagnose(proposal, result)
            if diag is not None:
                retry: Optional[Result] = None
                if diag.install_package and ctx.approved and "install_tool" in ctx.registry.names():
                    install = ctx.registry.dispatch("install_tool", target=ctx.target, params={"package": diag.install_package})
                    ctx.history.append(install)
                    if install.status == "success":
                        retry = ctx.registry.dispatch(proposal["tool"], target=proposal.get("target", ctx.target), params=proposal.get("params", {}))
                elif diag.retry_proposal:
                    retry = ctx.registry.dispatch(
                        diag.retry_proposal["tool"],
                        target=diag.retry_proposal.get("target", ctx.target),
                        params=diag.retry_proposal.get("params", {}),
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
        skill.observe(ctx, result)
        ctx.memory.set_fact(
            f"last_result:{skill.name}",
            {"tool": proposal["tool"], "status": result.status, "summary": result.summary[:500]},
            target=ctx.target,
            source=skill.name,
        )
        if self.on_step:
            self.on_step(skill, proposal, result)
        return result

    def run(self) -> Dict[str, Any]:
        ctx = self.ctx
        ctx.memory.start_run(ctx.run_id, ctx.goal, ctx.target)
        steps = 0
        status = "completed"
        while steps < self.max_steps:
            progressed = False
            for skill in self.skills:
                if skill.done(ctx):
                    continue
                if ctx.skill_steps.get(skill.name, 0) >= skill.max_steps:
                    continue
                proposal = skill.propose(ctx)
                if not proposal:
                    continue
                result = self._step(skill, proposal)
                steps += 1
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
