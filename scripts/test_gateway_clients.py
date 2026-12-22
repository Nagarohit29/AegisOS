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
import soak_timings as timings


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

    def test_failed_request_marks_phase_without_logging_headers_or_body(self):
        output = io.StringIO()
        with patch.object(support, "HTTPConnection") as factory, contextlib.redirect_stdout(output):
            connection = factory.return_value
            connection.sock.getsockname.return_value = ("127.0.0.1", 52000)
            connection.getresponse.side_effect = TimeoutError("private timeout")
            with self.assertRaises(TimeoutError):
                support.request("private body", {"Authorization": "private token"})
        self.assertRegex(output.getvalue(), r"^gateway_client_us=52000 [0-9]+ [0-9]+ 0 [0-9]+ 0 3\n$")
        connection.close.assert_called_once()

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

    def test_start_lag_is_separate_from_http_latency(self):
        def delayed(token, request_id, gate):
            start = int(request_id.split("-")[2]) * 30 + 0.125
            return start, start + 0.25

        with patch.object(soak, "send_request", side_effect=delayed), \
                soak.concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            intervals, lags, failures = soak.run_minute(executor, ["a", "b"], 1, 0, 0, 1)
        self.assertEqual(failures, [])
        self.assertEqual(lags, [125, 125])
        self.assertEqual([end - start for start, end in intervals], [0.25, 0.25])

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

    def test_refusals_fail_the_soak_with_only_a_known_category(self):
        for status, code, category in (
            (503, "dispatch_busy", "dispatch_busy"),
            (503, "audit_unavailable", "audit_unavailable"),
            (503, "audit_completion_unavailable", "audit_completion_unavailable"),
            (429, "rate_limited", "rate_limited"),
            (503, "private-detail", "RuntimeError"),
            (200, "dispatch_busy", "RuntimeError"),
            (503, ["private-detail"], "RuntimeError"),
        ):
            payload = {"error": {"code": code, "message": "private-detail"}}
            with self.subTest(code=code, status=status), \
                    patch.object(soak, "request", return_value=(status, payload)), \
                    contextlib.redirect_stdout(io.StringIO()) as captured:
                with self.assertRaises(SystemExit) as failure:
                    soak.main()
                self.assertEqual(failure.exception.code, 1)
                summary = captured.getvalue()
                self.assertIn("requests_completed=0\nrequests_failed=40", summary)
                self.assertEqual(summary.count(f"failure={category}\n"), 10)
                self.assertIn(f"dispatch_busy_count={40 if category == 'dispatch_busy' else 0}\n", summary)
                self.assertNotIn("private-detail", summary)

    def test_dispatch_busy_count_includes_failures_beyond_the_sample(self):
        failures = ["TimeoutError"] * 10 + ["dispatch_busy"] * 3
        with self.assertRaises(SystemExit) as failure:
            soak.report_summary(SimpleNamespace(requests_per_agent_per_minute=45),
                                10, [25.0], failures, 60.0)
        self.assertEqual(failure.exception.code, 1)
        summary = self.output.getvalue()
        self.assertIn("requests_failed=13\n", summary)
        self.assertIn("dispatch_busy_count=3\n", summary)
        self.assertNotIn("failure=dispatch_busy", summary)

    def test_worker_errors_fail_run_without_disclosing_details(self):
        with patch.object(soak, "request", side_effect=TimeoutError("private detail")):
            with self.assertRaises(SystemExit) as failure:
                soak.main()
        self.assertEqual(failure.exception.code, 1)
        summary = self.output.getvalue()
        self.assertIn("requests_completed=0\nrequests_failed=40", summary)
        self.assertEqual(summary.count("failure=TimeoutError"), 10)
        self.assertIn("dispatch_busy_count=0\n", summary)
        self.assertNotIn("private detail", summary)
        self.assertNotIn("fixture-", summary)

    def test_invalid_limits_rejected_before_agent_creation(self):
        for flag, value in (("--duration-seconds", "61"), ("--duration-seconds", "3660"), ("--workers", "65"),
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


class SoakTimings(unittest.TestCase):
    def setUp(self):
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.broker = (b"private broker startup\nsoak_store_us=0 1000 2000 3000\r\n"
                       b"soak_store_us=1000 2000 3000 4000\n")
        self.gateway = (b"private gateway startup\nsoak_pipe_us=1000 7000\n"
                        b"soak_pipe_us=1000 11000\nsoak_route_us=2000 21000\n")

    def check_logs(self, expected=1):
        return timings.main([str(expected)], io.BytesIO(self.broker + self.gateway))

    def test_matched_breakdown_uses_the_same_slowest_request(self):
        # The largest storage time belongs to the faster dispatch.
        self.broker += b"soak_store_us=1000 0 0 0\n" * 2
        self.gateway += b"soak_pipe_us=0 2000\n" * 2 + b"soak_route_us=4000 50000\n"
        self.assertEqual(self.check_logs(2), 0)
        report = self.output.getvalue()
        self.assertIn("soak_timing=record samples=4", report)
        self.assertIn("soak_timing=store_per_request samples=2 p50_ms=16.000", report)
        self.assertIn("slowest_dispatch_ms=50.000 pipe_including_store_ms=4.000 store_ms=2.000", report)
        self.assertNotIn("private", report)

    def test_storage_details_describe_the_same_slowest_append(self):
        self.broker += (b"soak_sync_us=0 0 750 250 1600 900 2000\n"
                        b"soak_sync_us=125 600 500 1000 2100 2300 1500\n")
        self.assertEqual(self.check_logs(), 0)
        self.assertEqual(timings.main(["--storage", "2"], io.BytesIO(self.broker)), 0)
        self.assertEqual(timings.main(["--storage", "3"], io.BytesIO(self.broker)), 1)
        report = self.output.getvalue()
        self.assertIn("soak_timing=record_flush samples=2 p50_ms=2.100", report)
        self.assertIn("slowest_append_us=10000 segment_open_us=125 segment_verify_us=600 "
                      "intent_flush_us=500 intent_publish_us=1000 record_flush_us=2100 "
                      "commit_flush_us=2300 commit_publish_us=1500", report)
        self.assertNotIn("private", report)

    def test_storage_details_reject_partial_invalid_and_impossible_data(self):
        self.assertEqual(timings.main(["--storage", "2"], io.BytesIO(self.broker)), 1)
        original = self.broker
        valid = b"soak_sync_us=0 0 250 750 2000 1000 2000\n"
        for bad in (b"", valid * 2, b"soak_sync_us=0 private\n", b"soak_sync_us=1 2 3\n",
                    b"soak_sync_us=1 0 0 0 0 0 0\n", b"soak_sync_us=0 0 501 500 0 0 0\n",
                    b"soak_sync_us=0 0 0 0 2001 0 0\n", b"soak_sync_us=0 0 0 0 0 1 3000\n"):
            with self.subTest(bad=bad):
                self.broker = original + bad + valid
                self.assertEqual(self.check_logs(), 1)
        self.assertNotIn("private", self.output.getvalue())

    def test_lookup_split_uses_same_slowest_wait_and_supports_older_logs(self):
        original = self.gateway
        self.gateway += b"soak_lookup_us=120 50\n"
        self.assertEqual(self.check_logs(), 0)
        self.assertNotIn("lookup_slot_wait", self.output.getvalue())
        self.broker *= 2
        self.gateway += b"soak_lookup_split_us=110 2 8\r\n"
        self.gateway += original + b"soak_lookup_us=90 200\nsoak_lookup_split_us=1 0 89\n"
        self.assertEqual(self.check_logs(2), 0)
        report = self.output.getvalue()
        self.assertIn("soak_timing=lookup_slot_wait samples=2 p50_ms=0.110", report)
        self.assertIn("soak_timing=lookup_prepare samples=2 p50_ms=0.002", report)
        self.assertIn("soak_timing=lookup_worker_start samples=2 p50_ms=0.089", report)
        self.assertIn("slowest_lookup_wait_us=120 slot_us=110 prepare_us=2 "
                      "worker_start_us=8 agent_lookup_us=50", report)

    def test_lookup_split_rejects_unpaired_malformed_or_inconsistent_rows(self):
        lookup = b"soak_lookup_us=10 40\n"
        detail = b"soak_lookup_split_us=7 1 2\n"
        original = self.gateway
        for bad in (detail, detail + lookup, lookup + detail * 2,
                    lookup + b"soak_lookup_split_us=7 1 1\n",
                    lookup + b"soak_lookup_split_us=7 1 3\n",
                    lookup + b"soak_lookup_split_us=7 private 3\n",
                    lookup + b"soak_lookup_split_us=7 3\n"):
            with self.subTest(bad=bad):
                self.gateway = original + bad
                self.assertEqual(self.check_logs(), 1)
        self.broker *= 2
        for partial in (lookup + detail + lookup, lookup * 2 + detail, lookup * 2 + detail * 2):
            self.gateway = original * 2 + partial
            self.assertEqual(self.check_logs(2), 1)
        self.assertNotIn("private", self.output.getvalue())

    def test_guard_report_splits_the_same_wait_across_multiple_prior_owners(self):
        # Last waiter saw a 10 us gap, a 40 us hold including 30 us of
        # output, a 5 us gap, then only the final 15 us of the first hold.
        self.broker *= 3
        self.gateway *= 3
        for wait, guard in ((0, b"0 0 0 0"), (3, b"1 100 20 5"), (70, b"1 40 30 10")):
            self.gateway += (f"soak_lookup_us={wait} 2\nsoak_lookup_split_us={wait} 0 0\n"
                             "soak_lookup_guard_us=").encode() + guard + b"\n"
        self.assertEqual(self.check_logs(3), 0)
        report = self.output.getvalue()
        self.assertIn("soak_timing=lookup_hold samples=2 p50_ms=0.100", report)
        self.assertIn("soak_timing=lookup_output samples=2 p50_ms=0.030", report)
        self.assertIn("soak_timing=lookup_handoff samples=1 p50_ms=0.010", report)
        self.assertIn("slowest_slot_us=70 prior_work_us=10 prior_output_us=45 "
                      "between_holds_us=15 unobserved_us=0", report)

    def test_missing_predecessor_cannot_be_treated_as_a_completed_hold(self):
        self.gateway += (b"soak_lookup_us=50 3\nsoak_lookup_split_us=50 0 0\n"
                         b"soak_lookup_guard_us=0 0 0 0\n")
        self.assertEqual(self.check_logs(), 0)
        report = self.output.getvalue()
        self.assertIn("unobserved_us=50", report)
        self.assertNotIn("soak_timing=lookup_hold ", report)

    def test_guard_report_rejects_bad_records_and_never_discloses_input(self):
        original = self.gateway
        base = b"soak_lookup_us=10 4\n"
        split = b"soak_lookup_split_us=10 0 0\n"
        guard = b"soak_lookup_guard_us=0 0 0 0\n"
        for bad in (guard, base + guard, base + guard + split, base + split + guard * 2,
                    base + split + b"soak_lookup_guard_us=1 private 0 0\n",
                    base + split + b"soak_lookup_guard_us=0 5 3 1\n",
                    base + split + b"soak_lookup_guard_us=1 7 8 0\n",
                    base + split + b"soak_lookup_guard_us=2 9 8 0\n"):
            with self.subTest(bad=bad):
                self.gateway = original + bad
                self.assertEqual(self.check_logs(), 1)
        self.broker *= 2
        self.gateway = (original + base + split) * 2 + guard
        self.assertEqual(self.check_logs(2), 1)
        self.gateway = (original + base + split + guard) + original + base + split
        self.assertEqual(self.check_logs(2), 1)
        self.assertNotIn("private", self.output.getvalue())

    def test_service_report_separates_dispatch_from_waiting(self):
        sample = (b"gateway_client_us=1234 100 200 30000 31000 200 0\n"
                  b"gateway_connection_us=1234 30000 1000 28500 200 0\n")
        self.gateway += b"soak_wait_us=100 1600 50\n"
        self.gateway += b"soak_lookup_us=10 40\nsoak_lookup_split_us=7 1 2\n"
        self.assertEqual(timings.main(["--connections"], io.BytesIO(self.gateway + sample)), 0)
        report = self.output.getvalue()
        self.assertIn("soak_timing=before_dispatch samples=1 p50_ms=2.000", report)
        self.assertIn("soak_timing=before_queue samples=1 p50_ms=0.100", report)
        self.assertIn("soak_timing=lookup_wait samples=1 p50_ms=0.010", report)
        self.assertIn("soak_timing=lookup_slot_wait samples=1 p50_ms=0.007", report)
        self.assertIn("soak_timing=lookup_worker_start samples=1 p50_ms=0.002", report)
        self.assertIn("soak_timing=agent_lookup samples=1 p50_ms=0.040", report)
        self.assertIn("soak_timing=dispatch_queue samples=1 p50_ms=1.600", report)
        self.assertIn("soak_timing=worker_wait samples=1 p50_ms=0.050", report)
        self.assertIn("soak_timing=pipe_connect samples=2 p50_ms=1.000", report)
        self.assertIn("soak_timing=pipe_exchange samples=2 p50_ms=11.000", report)
        self.assertIn("soak_timing=dispatch samples=1 p50_ms=21.000", report)
        self.assertNotIn("private", report)

    def test_connection_report_checks_both_sides_and_preserves_partial_failures(self):
        client = b"gateway_client_us=1234 200 300 8600 8750 200 0\n"
        gateway = b"gateway_connection_us=1234 8160 80 8000 200 0\n"
        args = ["--with-connections", "1"]
        stream = self.broker + self.gateway + client + gateway
        self.assertEqual(timings.main(args, io.BytesIO(stream)), 0)
        lookup = b"soak_lookup_us=10 40\n"
        self.assertEqual(timings.main(args, io.BytesIO(stream + lookup)), 0)
        self.assertEqual(timings.main(args, io.BytesIO(stream + lookup * 2)), 1)
        self.assertEqual(timings.main(args, io.BytesIO(stream + b"soak_lookup_us=1 private\n")), 1)
        self.assertNotIn("private", self.output.getvalue())
        self.assertIn("connection_pairs=1 unmatched_clients=0", self.output.getvalue())
        self.assertEqual(timings.main(args, io.BytesIO(self.broker + self.gateway)), 1)
        failure = b"gateway_client_us=1234 200 300 0 3000300 0 3\n"
        denied = b"gateway_connection_us=1234 600 80 400 401 0\n"
        self.assertEqual(timings.main(["--connections"], io.BytesIO(failure + denied)), 1)
        self.assertIn("client_phase=headers exit=complete client_status=0 gateway_status=401",
                      self.output.getvalue())
        self.assertNotIn("private", self.output.getvalue())

    def test_malformed_wait_diagnostics_do_not_disclose_input(self):
        for line in (b"soak_wait_us=1 2", b"soak_wait_us=1 private 3", b"soak_wait_us=1 2 -3"):
            self.assertEqual(timings.main(["--connections"], io.BytesIO(line)), 1)
        self.assertNotIn("private", self.output.getvalue())

    def test_reused_ports_are_never_correlated_by_guessing(self):
        rows = (b"gateway_client_us=5632 1 2 30 32 200 0\n"
                b"gateway_connection_us=5632 27 1 22 200 0\n") * 2
        self.assertEqual(timings.main(["--connections"], io.BytesIO(rows)), 0)
        self.assertIn("connection_pairs=0 unmatched_clients=2", self.output.getvalue())
        self.assertNotIn("total_us=", self.output.getvalue())

    def test_inconsistent_connections_do_not_count_as_success(self):
        client = b"gateway_client_us=1234 1 2 3 4 401 0\n"
        valid = b"gateway_connection_us=1234 4 1 2 401 0\n"
        for gateway in (valid.replace(b"1234", b"1235"), valid.replace(b"401", b"200"),
                        valid.replace(b"401 0", b"401 6")):
            self.assertEqual(timings.main(["--connections"], io.BytesIO(client + gateway)), 1)
        self.assertEqual(timings.main(["--connections"], io.BytesIO(client * 2 + valid)), 1)
        self.assertEqual(timings.main(["--connections"], io.BytesIO(client + valid)), 0)

    def test_rejects_invalid_connection_telemetry(self):
        for invalid in (b"gateway_client_us=99999 1 2 3 4 200 0",
                        b"gateway_client_us=123 1 2 3 4 200 5",
                        b"gateway_connection_us=123 4 3 2 200 0",
                        b"gateway_connection_us=123 4 1 1 200 8",
                        b"gateway_connection_us=private"):
            self.assertEqual(timings.main(["--connections"], io.BytesIO(invalid)), 1)
        self.assertNotIn("private", self.output.getvalue())

    def test_rejects_missing_extra_and_malformed_timings_without_log_contents(self):
        for expected in (0, 2):
            self.assertEqual(self.check_logs(expected), 1)
        original = self.broker
        for fields in (b"0 1 2 3", b"0 1", b"0 0 0 private", b"-1 0 0 0", b"9" * 13 + b" 0 0 0"):
            with self.subTest(fields=fields):
                self.broker = original + b"soak_store_us=" + fields + b"\n"
                self.assertEqual(self.check_logs(), 1)
        self.broker = original
        self.gateway = b""
        self.assertEqual(self.check_logs(), 1)
        self.assertNotIn("private", self.output.getvalue())
        self.assertNotIn("slowest_dispatch", self.output.getvalue())

    def test_rejects_impossible_nested_durations(self):
        original = self.gateway
        for value in (b"soak_pipe_us=0 100", b"soak_pipe_us=50000 7000"):
            self.gateway = original.replace(b"soak_pipe_us=1000 7000", value)
            self.assertEqual(self.check_logs(), 1)
        self.assertNotIn("slowest_dispatch", self.output.getvalue())

    def test_only_a_request_count_is_accepted_on_the_command_line(self):
        for args in ([], ["private.log"], ["broker.log", "gateway.log", "1"]):
            self.assertEqual(timings.main(args, io.BytesIO(self.broker + self.gateway)), 1)
        self.assertNotIn("private", self.output.getvalue())
        self.assertNotIn("slowest_dispatch", self.output.getvalue())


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
