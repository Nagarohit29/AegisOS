"""Offline regressions for the gateway harness. No broker or listener required."""

import contextlib
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import gateway_test_support as support
import smoke_local_api as smoke
import soak_local_api as soak


class GatewayFixtures(unittest.TestCase):
    def setUp(self):
        # Replace only the module's environment view, never the user's profile.
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.base = Path(directory)
        self.local = self.base / f"AegisOS-GatewayTest-{uuid.uuid4().hex}" / "Local"
        self.store = self.local / "AegisOS" / "agents"
        self.store.mkdir(parents=True)
        self.key = "LOCALAPPDATA" if os.name == "nt" else "XDG_DATA_HOME"
        self.environment = {self.key: str(self.local)}
        self.enterContext(patch.object(support.tempfile, "gettempdir", return_value=directory))
        self.enterContext(patch.object(support, "os", SimpleNamespace(name=os.name, environ=self.environment)))

    def test_normal_profile_and_wrong_parent_refused(self):
        for path in (self.base / "Local", self.base / "other" / self.local.parent.name / "Local"):
            self.environment[self.key] = str(path)
            with self.assertRaises(ValueError):
                support.test_agents(1)
            self.assertFalse(path.exists())

    def test_nonempty_store_untouched(self):
        sentinel = self.store / "existing.json"
        sentinel.write_text("keep", encoding="ascii")
        with self.assertRaises(ValueError):
            support.test_agents(1)
        self.assertEqual(list(self.store.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_text(encoding="ascii"), "keep")

    def test_reparse_point_refused_before_write(self):
        with patch.object(Path, "lstat") as info:
            info.return_value.st_mode = stat.S_IFDIR
            info.return_value.st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT
            with self.assertRaises(ValueError):
                support.test_agents(1)
        self.assertFalse(any(self.store.iterdir()))

    def test_soak_agents_distinct_and_hash_only(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            agents = support.test_agents(10)
        self.assertFalse(output.getvalue())
        self.assertEqual(len({token for _, token in agents}), 10)
        self.assertEqual(len(list(self.store.iterdir())), 10)
        for agent_id, token in agents:
            contents = (self.store / f"{agent_id}.json").read_text(encoding="ascii")
            record = json.loads(contents)
            self.assertEqual(record["capabilities"], ["system_info_read"])
            self.assertEqual(record["filesystem_roots"], [])
            self.assertEqual(record["token_hash_hex"], hashlib.sha256(bytes.fromhex(token)).hexdigest())
            self.assertFalse(any(secret in contents for _, secret in agents))

    def test_process_list_only_on_explicit_single_agent(self):
        with self.assertRaises(ValueError):
            support.test_agents(10, process_list=True)
        [(agent_id, _)] = support.test_agents(1, process_list=True)
        record = json.loads((self.store / f"{agent_id}.json").read_text(encoding="ascii"))
        self.assertEqual(record["capabilities"], ["system_info_read", "process_list_read"])

    def test_redirected_enrollment_rejects_wrong_error_output_or_side_effects(self):
        with patch.object(smoke, "release_cli"), patch.object(smoke.subprocess, "run") as run:
            result = run.return_value
            result.returncode = 1
            result.stderr = "interactive terminal"
            result.stdout = ""
            smoke.check_redirected_enrollment()
            for field, value in (("returncode", 0), ("stderr", "other"), ("stdout", "a" * 64)):
                with patch.object(result, field, value), self.assertRaises(RuntimeError):
                    smoke.check_redirected_enrollment()

            def simulate_write(*args, **kwargs):
                (self.store / "unexpected.json").touch()
                return result

            run.side_effect = simulate_write
            with self.assertRaises(RuntimeError):
                smoke.check_redirected_enrollment()


class GatewayClients(unittest.TestCase):
    def test_old_path_and_url_options_are_rejected(self):
        for client, flag in ((smoke, "--cli"), (smoke, "--store-dir"), (smoke, "--token-output"),
                             (soak, "--token-files"), (soak, "--url")):
            with patch("sys.argv", ["test", flag, "unused"]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as result:
                    client.main()
                self.assertEqual(result.exception.code, 2)

    def test_arbitrary_ports_rejected_before_accessing_fixtures(self):
        for client in (smoke, soak):
            with self.subTest(client=client.__name__), patch("sys.argv", ["test", "--port", "8000"]), \
                    patch.object(client, "test_agents") as agents, \
                    patch.object(smoke, "check_redirected_enrollment") as enroll, \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    client.main()
                self.assertEqual(error.exception.code, 2)
                enroll.assert_not_called()
                agents.assert_not_called()

    def test_smoke_uses_only_the_isolated_gateway(self):
        with patch.object(smoke.socket, "create_connection") as connect:
            channel = connect.return_value.__enter__.return_value
            channel.recv.side_effect = [b"HTTP/1.1 400 Bad Request\\r\\n", b"", b""]
            self.assertEqual(smoke.raw_http_status(b"test"), 400)
            smoke.raw_connection_close_seconds(b"test")
            self.assertEqual(connect.call_count, 2)
            for call in connect.call_args_list:
                self.assertEqual(call.args, (("127.0.0.1", 37652),))

        with patch.object(smoke, "HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value.__enter__.return_value
            response.status = 401
            response.getheader.return_value = "no-store"
            response.read.return_value = b'{"error":{"code":"unauthorized"}}'
            smoke.check_session_refusal({}, 401, "unauthorized")
            connect.assert_called_once_with("127.0.0.1", 37652, timeout=3)
            connect.return_value.close.assert_called_once()

    def test_cli_is_the_repository_release_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            script = root / "scripts" / "smoke_local_api.py"
            script.parent.mkdir()
            script.touch()
            binary = root / "target" / "release" / ("aegisctl.exe" if os.name == "nt" else "aegisctl")
            binary.parent.mkdir(parents=True)
            with patch.object(smoke, "__file__", str(script)):
                with self.assertRaises(FileNotFoundError):
                    smoke.release_cli()
                binary.touch()
                self.assertEqual(smoke.release_cli(), binary)

    def test_loopback_only_and_no_redirects(self):
        with patch.object(support, "HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value.__enter__.return_value
            response.status = 307
            with self.assertRaises(RuntimeError):
                soak.send_request("dummy", "test")
            connect.assert_called_once_with("127.0.0.1", 37652, timeout=10)
            connect.return_value.close.assert_called_once()
            response.read.assert_not_called()


class SoakClient(unittest.TestCase):
    def setUp(self):
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.clock = 0.0

        def advance(seconds):
            self.clock += seconds

        self.enterContext(patch.object(soak, "time", SimpleNamespace(
            monotonic=lambda: self.clock, sleep=advance,
        )))
        self.enterContext(patch("sys.argv", [
            "soak", "--duration-seconds", "120", "--requests-per-agent-per-minute", "2",
        ]))
        agents = [(str(index), f"fixture-{index}") for index in range(10)]
        self.agents = self.enterContext(patch.object(soak, "test_agents", return_value=agents))

    @staticmethod
    def success(body, headers, timeout):
        return 200, {"status": "ok", "request_id": json.loads(body)["request_id"]}

    def test_rate_and_unique_requests_across_minutes(self):
        with patch.object(soak, "request", side_effect=self.success) as send:
            soak.main()
        self.agents.assert_called_once_with(10)
        self.assertEqual(self.clock, 117)
        self.assertEqual(send.call_count, 40)
        ids = set()
        for call in send.call_args_list:
            body, headers = call.args
            payload = json.loads(body)
            self.assertEqual(payload["operation"], "system_info")
            request_id = payload["request_id"]
            ids.add(request_id)
            self.assertEqual(headers["Authorization"], "Bearer fixture-" + request_id.split("-")[2])
        self.assertEqual(ids, {f"soak-{m}-{a}-{i}" for m in range(2) for a in range(10) for i in range(2)})
        self.assertIn("requests_completed=40\nrequests_failed=0", self.output.getvalue())

    def test_synchronized_groups_keep_the_same_per_agent_budget(self):
        argv = ["soak", "--duration-seconds", "120", "--requests-per-agent-per-minute", "2",
                "--workers", "10", "--burst-sizes", "5", "10"]
        with patch("sys.argv", argv), patch.object(soak, "request", side_effect=self.success) as send, \
                patch.object(soak.threading, "Barrier", wraps=soak.threading.Barrier) as groups:
            soak.main()
        self.assertEqual([call.args[0] for call in groups.call_args_list], [5, 5, 5, 5, 10, 10])
        requests = [json.loads(call.args[0])["request_id"] for call in send.call_args_list]
        self.assertCountEqual(requests, [f"soak-{m}-{a}-{i}"
                                         for m in range(2) for a in range(10) for i in range(2)])
        self.assertEqual(self.clock, 90)
        self.assertIn("burst_size=5", self.output.getvalue())
        self.assertIn("burst_size=10", self.output.getvalue())

    def test_peak_counts_overlapping_requests_and_releases_finished_slots(self):
        self.assertEqual(soak.peak_overlap([]), 0)
        self.assertEqual(soak.peak_overlap([(1, 7), (2, 4), (4, 5), (6, 8)]), 2)
        self.assertEqual(soak.peak_overlap([(1, 2)] * 10), 10)

    def test_invalid_bursts_rejected_before_creating_agents(self):
        for options in (["--burst-sizes", "5", "10"],
                        ["--burst-sizes", "3", "3", "3"],
                        ["--burst-sizes", "1", "5", "10", "--workers", "9"]):
            with self.subTest(options=options), patch("sys.argv", ["soak", *options]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                soak.main()
            self.assertEqual(error.exception.code, 2)
        self.agents.assert_not_called()

    def test_success_for_another_request_is_rejected(self):
        for payload in ({"status": "ok"}, {"status": "ok", "request_id": "other"}):
            with patch.object(soak, "request", return_value=(200, payload)), self.assertRaises(RuntimeError):
                soak.send_request("dummy", "test")

    def test_worker_errors_fail_run_without_disclosing_details(self):
        with patch.object(soak, "request", side_effect=TimeoutError("private detail")):
            with self.assertRaises(SystemExit) as failure:
                soak.main()
        self.assertEqual(failure.exception.code, 1)
        summary = self.output.getvalue()
        self.assertIn("requests_completed=0\nrequests_failed=40", summary)
        self.assertEqual(summary.count("failure=TimeoutError"), 10)
        self.assertNotIn("private detail", summary)
        self.assertNotIn("fixture-", summary)

    def test_invalid_limits_rejected_before_agent_creation(self):
        for flag, value in (("--duration-seconds", "61"), ("--workers", "65"),
                            ("--requests-per-agent-per-minute", "56")):
            with self.subTest(flag=flag), patch("sys.argv", ["soak", flag, value]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                soak.main()
            self.assertEqual(error.exception.code, 2)
        self.agents.assert_not_called()

    def test_failed_operation_is_not_counted_as_success(self):
        with patch.object(soak, "request", return_value=(200, {"status": "failed"})):
            with self.assertRaises(RuntimeError):
                soak.send_request("dummy", "test")


class SmokeClient(unittest.TestCase):
    def test_process_list_bounds_and_denial(self):
        data = {"processes": [None] * 4096, "truncated": True}
        with patch.object(smoke, "request", return_value=(200, {"status": "ok", "data": data})):
            smoke.check_process_list({}, True)
            data["processes"].append(None)
            with self.assertRaises(AssertionError):
                smoke.check_process_list({}, True)
            with self.assertRaises(AssertionError):
                smoke.check_process_list({}, False)

    def test_smoke_rechecks_access_after_revocation(self):
        output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch("sys.argv", [
            "smoke", "--expected-system-status", "200", "--load-requests", "2", "--check-connection-timeout",
        ]))
        self.enterContext(patch.object(smoke, "check_redirected_enrollment"))
        self.enterContext(patch.object(smoke, "test_agents", return_value=[("agent-id", "fixture-token")]))
        self.enterContext(patch.object(smoke, "release_cli", return_value="test-cli"))
        revoke = self.enterContext(patch.object(smoke.subprocess, "run"))
        revoke.return_value.stdout = "Agent revoked"
        sessions = self.enterContext(patch.object(smoke, "check_session_refusal"))
        self.enterContext(patch.object(smoke, "raw_connection_close_seconds", return_value=10))
        self.enterContext(patch.object(smoke, "raw_http_status", side_effect=[
            400, 400, 413, 200, 400, 400, 403, 415, 401, 403,
        ]))
        ok = (200, {"status": "ok", "data": {}})
        denied = (403, {"error": {"code": "capability_not_granted"}})
        with patch.object(smoke, "request", side_effect=[
            ok, ok, (415, {}), denied, denied, denied, (401, {}), ok, ok, (401, {}),
        ]) as send:
            smoke.main()
        self.assertEqual(revoke.call_args.args[0], ["test-cli", "agent", "revoke", "agent-id"])
        self.assertEqual(send.call_count, 10)
        self.assertNotIn("Authorization", send.call_args_list[6].args[1])
        self.assertEqual(send.call_args.args[1], send.call_args_list[0].args[1])
        self.assertEqual([call.args[1] for call in sessions.call_args_list], [401, 403, 401])
        self.assertIn("2 concurrent-client requests", output.getvalue())
        self.assertNotIn("fixture-token", output.getvalue())


if __name__ == "__main__":
    unittest.main()
