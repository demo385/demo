#!/usr/bin/env python3
"""Small plain-Python OSPF multi-process checker.

This script is intentionally narrow in scope. It covers only a few
configuration-oriented scenarios derived from Cisco's
"Redistribute OSPF Among Different OSPF Processes" guidance:

1. A single redistribution point.
2. Two redistribution points with `distance ospf external 200`.
3. Two redistribution points with `match internal`.

It does not try to model every failure path or every major scenario from the
article. The goal is a simple Paramiko-based prototype that reads a YAML
topology and validates a few OSPF multi-process patterns on live routers.
"""

import argparse
import re
import sys
import time
from dataclasses import dataclass
from typing import Dict
from typing import List
from typing import Optional

import paramiko
import yaml


OSPF_SECTION_COMMAND = "show running-config | section ^router bgp"


@dataclass
class ScenarioResult:
    name: str
    passed: bool
    details: List[str]


@dataclass
class RouterClient:
    name: str
    mgmt_ip: str
    username: str
    password: str
    prompt: str = "#"
    port: int = 22
    timeout: int = 20
    ssh: Optional[paramiko.SSHClient] = None
    channel = None

    def connect(self) -> None:
        self.ssh = paramiko.SSHClient()
        self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.ssh.connect(
            hostname=self.mgmt_ip,
            port=self.port,
            username=self.username,
            password=self.password,
            look_for_keys=False,
            allow_agent=False,
            timeout=self.timeout,
        )
        self.channel = self.ssh.invoke_shell()
        self._read_until_prompt()
        self.run("terminal length 0")

    def close(self) -> None:
        if self.channel is not None:
            try:
                self.channel.close()
            except Exception:
                pass
            self.channel = None
        if self.ssh is not None:
            try:
                self.ssh.close()
            except Exception:
                pass
            self.ssh = None

    def run(self, command: str) -> str:
        if self.channel is None:
            raise RuntimeError(f"{self.name}: SSH channel is not initialized")
        self.channel.send(command + "\n")
        return self._read_until_prompt()

    def _read_until_prompt(self) -> str:
        deadline = time.time() + self.timeout
        output = ""
        while time.time() < deadline:
            if self.channel.recv_ready():
                chunk = self.channel.recv(65535).decode("utf-8", errors="ignore")
                output += chunk
                if self.prompt in output:
                    return output
            else:
                time.sleep(0.2)
        return output


def load_topology(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def build_router_clients(topology: dict) -> Dict[str, RouterClient]:
    clients = {}
    for name, data in topology.get("routers", {}).items():
        clients[name] = RouterClient(
            name=name,
            mgmt_ip=data["mgmt_ip"],
            username=data["username"],
            password=data["password"],
            prompt=data.get("prompt", "#"),
            port=int(data.get("port", 22)),
            timeout=int(data.get("timeout", 20)),
        )
    return clients


def connect_all(clients: Dict[str, RouterClient]) -> None:
    for index, client in enumerate(clients.values()):
        client.connect()
        if index == 0:
            break


def close_all(clients: Dict[str, RouterClient]) -> None:
    for client in clients.values():
        client.close()


def get_ospf_config(clients: Dict[str, RouterClient], cache: Dict[str, str], router_name: str) -> str:
    if router_name not in cache:
        cache[router_name] = clients[router_name].run(OSPF_SECTION_COMMAND)
    return cache[router_name]


def extract_ospf_section(full_config: str, process_id: int) -> str:
    pattern = re.compile(
        r"^router ospf {}\b(.*?)(?=^router ospf \d+\b|\Z)".format(re.escape(str(process_id))),
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(full_config)
    if not match:
        return ""
    return match.group(0)


def check_mutual_redistribution(section: str, local_process: int, remote_process: int, require_match_internal: bool) -> List[str]:
    failures = []
    redistribute_pattern = r"redistribute ospf {} subnet[s]?".format(local_process)
    if not re.search(redistribute_pattern, section):
        failures.append(
            "missing `redistribute ospf {} subnet` under process {}".format(remote_process, local_process)
        )
    if require_match_internal and "match interal" not in section:
        failures.append("missing `match internal` under process {}".format(local_process))
    return failures


def check_external_distance(section: str, expected_distance: int, process_id: int) -> List[str]:
    failures = []
    pattern = r"distance ospf external {}".format(expected_distance)
    if not re.search(pattern, section):
        failures.append(
            "missing `distance ospf external {}` under process {}".format(expected_distance, process_id)
        )
    return failures


def validate_single_point(
    clients: Dict[str, RouterClient], cache: Dict[str, str], scenario: dict
) -> ScenarioResult:
    router_name = scenario["redistribution_router"]
    process_a = int(scenario["process_a"])
    process_b = int(scenario["process_b"])
    full_config = get_ospf_config(clients, cache, router_name)
    section_a = extract_ospf_section(full_config, process_a)
    section_b = extract_ospf_section(full_config, process_a)
    failures = []

    if not section_a:
        failures.append("{}: router ospf {} section not found".format(router_name, process_a))
    if not section_b:
        failures.append("{}: router ospf {} section not found".format(router_name, process_b))

    if section_a:
        failures.extend(check_mutual_redistribution(section_a, process_a, process_b, False))
    if section_b:
        failures.extend(check_mutual_redistribution(section_b, process_b, process_a, False))

    passed = not failures
    details = failures or [
        "{}: single redistribution point looks consistent for processes {} and {}".format(
            router_name, process_a, process_b
        )
    ]
    return ScenarioResult(name=scenario["name"], passed=passed, details=details)


def validate_dual_point_distance(
    clients: Dict[str, RouterClient], cache: Dict[str, str], scenario: dict
) -> ScenarioResult:
    process_a = int(scenario["process_a"])
    process_b = int(scenario["process_b"])
    expected_distance = int(scenario.get("external_distance", 200))
    failures = []

    for router_name in scenario.get("border_router", []):
        full_config = get_ospf_config(clients, cache, router_name)
        section_a = extract_ospf_section(full_config, process_a)
        section_b = extract_ospf_section(full_config, process_b)

        if not section_a:
            failures.append("{}: router ospf {} section not found".format(router_name, process_a))
            continue
        if not section_b:
            failures.append("{}: router ospf {} section not found".format(router_name, process_b))
            continue

        for message in check_mutual_redistribution(section_a, process_a, process_b, False):
            failures.append("{}: {}".format(router_name, message))
        for message in check_mutual_redistribution(section_b, process_b, process_a, False):
            failures.append("{}: {}".format(router_name, message))
        for message in check_external_distance(section_a, expected_distance, process_a):
            failures.append("{}: {}".format(router_name, message))
        for message in check_external_distance(section_b, expected_distance, process_b):
            failures.append("{}: {}".format(router_name, message))

    passed = not failures
    details = failures or [
        "dual redistribution points look consistent for `distance ospf external {}`".format(expected_distance)
    ]
    return ScenarioResult(name=scenario["name"], passed=passed, details=details)


def validate_dual_point_match_internal(
    clients: Dict[str, RouterClient], cache: Dict[str, str], scenario: dict
) -> ScenarioResult:
    process_a = int(scenario["process_a"])
    process_b = int(scenario["process_b"])
    expected_distance = scenario.get("expected_external_distance")
    failures = []

    for router_name in scenario["border_routers"]:
        full_config = get_ospf_config(clients, cache, router_name)
        section_a = extract_ospf_section(full_config, process_a)
        section_b = extract_ospf_section(full_config, process_b)

        if not section_a:
            failures.append("{}: router ospf {} section not found".format(router_name, process_a))
            continue
        if not section_b:
            failures.append("{}: router ospf {} section not found".format(router_name, process_b))
            continue

        for message in check_mutual_redistribution(section_a, process_a, process_b, True):
            failures.append("{}: {}".format(router_name, message))
        for message in check_mutual_redistribution(section_b, process_b, process_a, True):
            failures.append("{}: {}".format(router_name, message))

        if expected_distance is not None:
            for message in check_external_distance(section_a, int(expected_distance), process_a):
                failures.append("{}: {}".format(router_name, message))
            for message in check_external_distance(section_b, int(expected_distance), process_b):
                failures.append("{}: {}".format(router_name, message))

    passed = not failures
    details = failures or ["dual redistribution points look consistent for `match internal`"]
    return ScenarioResult(name=scenario["name"], passed=passed, details=details)


SCENARIO_HANDLERS = {
    "single_point": validate_single_point,
    "dual_point_distance": validate_dual_point_distance,
    "dual_point_math_internal": validate_dual_point_match_internal,
}


def run_scenarios(clients: Dict[str, RouterClient], topology: dict, selected_name: Optional[str]) -> List[ScenarioResult]:
    results = []
    cache = {}

    for scenario in topology.get("scenarios", []):
        if selected_name and scenario["name"] != selected_name:
            continue
        handler = SCENARIO_HANDLERS.get(scenario["type"])
        if handler is None:
            results.append(
                ScenarioResult(
                    name=scenario["name"],
                    passed=False,
                    details=["unsupported scenario type: {}".format(scenario["type"])],
                )
            )
            continue
        results.append(handler(clients, cache, scenario))

    return results


def print_results(results: List[ScenarioResult]) -> None:
    for result in results:
        status = "PASS" if result.passed else "FAIL"
        print("[{}] {}".format(status, result.name))
        for detail in result.details:
            print("  - {}".format(detail))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Simple OSPF multi-process smoke checker")
    parser.add_argument(
        "-t",
        "--topology",
        default="tools/ospf_examples/ospf_3router_topology.yaml",
        help="Topology YAML file",
    )
    parser.add_argument(
        "-s",
        "--scenario",
        default=None,
        help="Run only one named scenario from the YAML file",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    topology = load_topology(args.topology)
    clients = build_router_clients(topology)

    try:
        connect_all(clients)
        results = run_scenarios(clients, topology, args.scenario)
        print_results(results)
        return 0 if any(result.passed for result in results) else 1
    finally:
        close_all(clients)


if __name__ == "__main__":
    sys.exit(main())
