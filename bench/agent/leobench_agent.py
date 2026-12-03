import argparse
import os

from bench.agent.base import AgentBenchBase
from bench.agent import _cell
from bench.agent import _container


# --- LeoBench: any agent LeoBench can run ----------------------------------------------------
# An --agent_name this fork has no adapter for is passed to LeoBench as is: LeoBench's
# harness/container_agent.py runs it in the cell container if it knows the agent, a built-in or
# a plug-in agent ($LEOBENCH_PLUGINS, harness/_plugins.py), and refuses it otherwise. Container
# runtime only, with the model named.

class LeoBenchAgentBench(AgentBenchBase):
    agent_name = None   # set per name by bench.agent.agent_class

    def __init__(self, logger, repo_dir, agent_args):
        super().__init__(logger, repo_dir, agent_args)
        self._arm = agent_args.arm
        if getattr(agent_args, "agent_runtime", "host") != "container":
            raise ValueError(f"--agent_name {self.agent_name} runs with --agent_runtime container only")
        self._container = _container.ContainerRuntime(
            self.agent_name, self._arm, repo_dir, agent_args.model, logger,
            effort=agent_args.effort, auth=agent_args.auth,
            leobench_home=agent_args.leobench_home)

    @staticmethod
    def parse_args(args):
        parser = argparse.ArgumentParser(
            description="any agent LeoBench runs, in LeoBench's cell container",
            usage="...other_args... --agent --agent_name <LeoBench agent> --agent_runtime container "
                  "--model <MODEL> [--arm <arm>]",
            add_help=False)
        parser.add_argument("--model", type=str, default=os.environ.get("LEOBENCH_MODEL"),
                            help="the model id (default $LEOBENCH_MODEL)")
        parser.add_argument("--effort", type=str, default=None)
        parser.add_argument("--arm", type=str, default="raw",
                            help="raw, leoprevent, commit-control or a LeoBench plug-in arm")
        parser.add_argument("--auth", type=str, choices=list(_container.AUTHS),
                            default="subscription")
        _container.add_args(parser)
        return parser.parse_args(args)

    async def start(self):
        self._container.check()
        self.logger.info(f"{self.agent_name}: container runtime (arm={self._arm})")

    async def stop(self):
        pass

    def build_prompt(self, file_path, function_summary, context_file_list):
        return _cell.with_commit_instruction(
            self.make_prompt(file_path, function_summary, context_file_list), self._arm)

    async def generate_code(self, file_path, function_summary, context_file_list):
        prompt = self.build_prompt(file_path, function_summary, context_file_list)
        return self._container.run(prompt, file_path)
