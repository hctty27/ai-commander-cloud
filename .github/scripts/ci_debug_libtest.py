#!/usr/bin/env python3
"""Run the exact same-run Cloud debug libtest harness in CI-only shards.

No product runtime, release package or previous workflow artifact uses this
path. Fail if a requested ignored test is missing (libtest otherwise exits
successfully for an empty filter).
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

TESTS = {
    "storage::postgres_tests::fresh_postgres_tenant_device_persistence_and_scope",
    "abuse::tests::postgres_two_connections_exact_account_burst",
    "storage::postgres_tests::populated_sqlite_device_migration",
    "storage::cluster::broker::tests::authenticated_broker_exact_peer",
    "storage::cluster::runtime::tests::actual_nodes_drain_and_handoff_device_route",
}
BIN = Path("target/debug/cloud-ci-libtest")


def select_harness(lines):
    candidates = []
    for line in lines:
        row = json.loads(line)
        if (row.get("reason") == "compiler-artifact"
                and row.get("target", {}).get("name") == "ai_commander_cloud"
                and row.get("target", {}).get("kind") == ["lib"]
                and row.get("profile", {}).get("test") is True
                and row.get("executable")):
            candidates.append(Path(row["executable"]))
    if len(candidates) != 1:
        raise ValueError("expected one Cloud library test executable")
    return candidates[0]


def has_test(output, name):
    return output.splitlines().count(f"{name}: test") == 1


def checked_binary():
    if not BIN.is_file() or BIN.is_symlink():
        raise ValueError("missing exact Cloud test harness")
    return str(BIN.resolve())


def run_test(name):
    if name not in TESTS:
        raise ValueError("unknown Cloud fixture test")
    binary = checked_binary()
    args = [binary, name, "--ignored", "--exact"]
    listed = subprocess.check_output(args + ["--list"], text=True)
    if not has_test(listed, name):
        raise ValueError("requested ignored fixture missing from Cloud test harness")
    subprocess.run(args + ["--nocapture"], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stage = commands.add_parser("stage")
    stage.add_argument("messages", type=Path)
    run = commands.add_parser("run")
    run.add_argument("name", choices=sorted(TESTS))
    args = parser.parse_args()
    if args.command == "stage":
        with args.messages.open(encoding="utf-8") as stream:
            source = select_harness(stream)
        if source.is_symlink() or not source.is_file():
            raise ValueError("Cloud library test executable missing")
        shutil.copyfile(source, BIN)
        BIN.chmod(0o755)
        binary = checked_binary()
        for name in sorted(TESTS):
            if not has_test(subprocess.check_output(
                    [binary, name, "--ignored", "--exact", "--list"], text=True), name):
                raise ValueError(f"missing ignored Cloud fixture: {name}")
    else:
        run_test(args.name)


if __name__ == "__main__":
    main()
