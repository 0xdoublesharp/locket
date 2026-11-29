"""Exercise the mutation runner without compiling mutated workspaces."""

import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
import unittest.mock


ROOT = pathlib.Path(__file__).resolve().parents[1]

EXPECTED_AREAS = [
    ("policy_evaluation",
     {"crates/locket-core/src/policy/command.rs",
      "crates/locket-agent/src/handlers/policies.rs"}),
    ("env_merge",
     {"crates/locket-cli/src/commands/exec/run.rs",
      "crates/locket-agent/src/handlers/prepare_exec.rs"}),
    ("typed_error_map",
     {"crates/locket-core/src/error.rs",
      "crates/locket-cli/src/runtime/error.rs"}),
    ("authz_boundaries",
     {"crates/locket-agent/src/state/grant.rs",
      "crates/locket-agent/src/team_sync/pairing/owner.rs",
      "crates/locket-core/src/formats/team_join.rs"}),
    ("key_wrapping",
     {"crates/locket-platform/src/storage/master_key.rs",
      "crates/locket-platform/src/storage/keychain_access.rs"}),
    ("fleet_readiness",
     {"crates/locket-cli/src/commands/project/status.rs"}),
    ("run_supervision",
     {"crates/locket-cli/src/commands/exec/child_signals.rs"}),
]

# Records its arguments and the environment the runner gave it. Exits with
# MUTATION_TEST_EXIT for the first area, to model missed mutants.
RECORDER = """\
import json, os, sys
arguments = sys.argv[1:]
if arguments[:1] == ['mutants']:
    arguments = arguments[1:]
if '--version' in arguments:
    sys.exit(0)
calls = os.environ['MUTATION_TEST_CALLS']
first = not os.path.exists(calls) or os.path.getsize(calls) == 0
with open(calls, 'a') as output:
    output.write(json.dumps({
        'argv0': sys.argv[0],
        'arguments': arguments,
        'cargo': os.environ.get('CARGO'),
        'target_dir': os.environ.get('CARGO_TARGET_DIR'),
        'tmpdir': os.environ.get('TMPDIR'),
        'path': os.environ.get('PATH', ''),
    }) + '\\n')
sys.exit(int(os.environ.get('MUTATION_TEST_EXIT', '0')) if first else 0)
"""


def executable(path, text):
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class MutationSmokeTests(unittest.TestCase):
    def run_script(self, directory, *arguments, env=None, mock=True):
        calls = directory / "calls.jsonl"
        runner = directory / "mutants.py"
        runner.write_text(RECORDER)
        environment = {
            **os.environ,
            "MUTATION_TEST_CALLS": str(calls),
            "MUTATION_OUT_DIR": str(directory / "out"),
            "MUTATION_TMPDIR": str(directory / "copies"),
            **(env or {}),
        }
        if mock:
            environment["CARGO_MUTANTS"] = f"python3 {runner}"
        else:
            environment.pop("CARGO_MUTANTS", None)
        result = subprocess.run(
            ["bash", "scripts/mutation-smoke.sh", *arguments],
            cwd=ROOT,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        invocations = []
        if calls.exists():
            invocations = [json.loads(line) for line in calls.read_text().splitlines()]
        return result, invocations

    def selected_files(self, arguments):
        selected = set()
        for index, argument in enumerate(arguments):
            if argument == "--file":
                pattern = arguments[index + 1]
                matches = {str(path.relative_to(ROOT)) for path in ROOT.glob(pattern)}
                self.assertTrue(matches, f"mutation filter matches no files: {pattern}")
                selected.update(matches)
        return selected

    def test_every_security_area_selects_its_current_implementations(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            result, invocations = self.run_script(directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(invocations), len(EXPECTED_AREAS))
            outputs = set()
            for call, (area, required) in zip(invocations, EXPECTED_AREAS):
                arguments = call["arguments"]
                self.assertLessEqual(required, self.selected_files(arguments))
                self.assertIn("--cargo-arg=--offline", arguments)
                output = arguments[arguments.index("--output") + 1]
                self.assertEqual(output, str(directory / "out" / area))
                outputs.add(output)
            self.assertEqual(len(outputs), len(EXPECTED_AREAS))

    def test_named_areas_run_alone_and_unknown_areas_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            result, invocations = self.run_script(
                directory, "fleet_readiness", "run_supervision")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                [self.selected_files(call["arguments"]) for call in invocations],
                [EXPECTED_AREAS[5][1], EXPECTED_AREAS[6][1]],
            )
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            result, invocations = self.run_script(
                directory, env={"MUTATION_AREAS": "key_wrapping"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(invocations), 1)
            self.assertEqual(self.selected_files(invocations[0]["arguments"]),
                             EXPECTED_AREAS[4][1])
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            result, invocations = self.run_script(directory, "fleet_readiness", "no_such_area")
            self.assertEqual(result.returncode, 64)
            self.assertIn("unknown mutation area: no_such_area", result.stderr)
            self.assertEqual(invocations, [])

    def test_arguments_after_a_separator_reach_every_cargo_mutants_run(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            result, invocations = self.run_script(
                directory, "fleet_readiness", "run_supervision", "--", "--iterate",
                "--", "--bin", "locket")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(invocations), 2)
            for call in invocations:
                self.assertEqual(call["arguments"][-4:], ["--iterate", "--", "--bin", "locket"])

    def test_missed_mutants_in_one_area_still_run_the_rest(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            result, invocations = self.run_script(
                directory, env={"MUTATION_TEST_EXIT": "2"})
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(len(invocations), len(EXPECTED_AREAS))

    def test_a_routing_cargo_proxy_is_bypassed_for_the_real_cargo(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            proxy = directory / "steward" / "bin"
            proxy.mkdir(parents=True)
            # The proxy must never run: it would route every job into the
            # shared target directory below.
            executable(directory / "steward" / "cargo-steward",
                       "#!/bin/sh\necho proxy ran >&2\nexit 99\n")
            (proxy / "cargo").symlink_to("../cargo-steward")
            real = directory / "rustup" / "bin"
            real.mkdir(parents=True)
            runner = directory / "mutants.py"
            real_cargo = executable(
                real / "cargo", f'#!/bin/sh\nexec python3 "{runner}" "$@"\n')
            result, invocations = self.run_script(
                directory,
                "fleet_readiness",
                "run_supervision",
                mock=False,
                env={
                    "PATH": f"{proxy}:{real}:{os.environ['PATH']}",
                    "CARGO": str(proxy / "cargo"),
                    "CARGO_TARGET_DIR": str(directory / "shared-target"),
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("proxy ran", result.stderr)
            self.assertEqual(len(invocations), 2)
            for call in invocations:
                self.assertEqual(call["argv0"], str(runner))
                self.assertEqual(call["cargo"], str(real_cargo))
                self.assertIsNone(call["target_dir"])
                self.assertNotIn(str(proxy), call["path"].split(":"))
                self.assertEqual(call["tmpdir"], str(directory / "copies"))
                self.assertIn("--cargo-arg=--offline", call["arguments"])

    def test_without_a_proxy_the_first_cargo_on_path_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            real = directory / "bin"
            real.mkdir()
            runner = directory / "mutants.py"
            real_cargo = executable(
                real / "cargo", f'#!/bin/sh\nexec python3 "{runner}" "$@"\n')
            env = {"PATH": f"{real}:{os.environ['PATH']}"}
            environment_without_cargo = {key: value for key, value in os.environ.items()
                                         if key != "CARGO"}
            with unittest.mock.patch.dict(os.environ, environment_without_cargo, clear=True):
                result, invocations = self.run_script(
                    directory, "run_supervision", mock=False, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(invocations), 1)
            self.assertEqual(invocations[0]["cargo"], str(real_cargo))
            self.assertEqual(invocations[0]["path"].split(":")[0], str(real))


if __name__ == "__main__":
    unittest.main()
