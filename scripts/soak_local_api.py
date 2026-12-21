#!/usr/bin/env python3
"""Rate-limited, multi-minute AegisOS loopback gateway soak test."""

import argparse
import concurrent.futures
import json
import threading
import time

from gateway_test_support import request, test_agents


class GatewayRefusal(RuntimeError):
    """Carry only a recognized status and error pair into the soak report."""

    def __init__(self, status, payload):
        error = payload.get("error") if isinstance(payload, dict) else None
        code = error.get("code") if isinstance(error, dict) else None
        allowed = (
            (429, "rate_limited"),
            (503, "dispatch_busy"),
            (503, "audit_unavailable"),
            (503, "audit_completion_unavailable"),
        )
        self.category = code if (status, code) in allowed else "RuntimeError"
        super().__init__(self.category)


def send_request(token: str, request_id: str, gate=None) -> tuple[float, float]:
    body = json.dumps({
        "api_version": 1,
        "request_id": request_id,
        "operation": "system_info",
    })
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    if gate is not None:
        gate.wait(timeout=10)
    started = time.monotonic()
    status, payload = request(body, headers, timeout=10)
    finished = time.monotonic()
    if status != 200 or payload.get("status") != "ok" or payload.get("request_id") != request_id:
        raise GatewayRefusal(status, payload)
    return started, finished


def peak_overlap(intervals):
    """Count successful calls in flight. Ties release a slot before starting a new call."""
    changes = [(start, 1) for start, _ in intervals] + [(end, -1) for _, end in intervals]
    active = peak = 0
    for _, change in sorted(changes):
        active += change
        peak = max(peak, active)
    return peak


def percentile(values, fraction):
    if not values:
        return float("nan")
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * fraction))]


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--duration-seconds", type=int, default=180)
    parser.add_argument("--requests-per-agent-per-minute", type=int, default=45)
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--burst-sizes", type=int, nargs="+", choices=(1, 5, 10),
                        help="One synchronized group size per minute (default: evenly spaced)")
    args = parser.parse_args()

    if args.duration_seconds < 60 or args.duration_seconds > 3600 or args.duration_seconds % 60:
        parser.error("--duration-seconds must be a multiple of 60 between 60 and 3600")
    if not 1 <= args.requests_per_agent_per_minute <= 55:
        parser.error("--requests-per-agent-per-minute must be between 1 and 55")
    if not 1 <= args.workers <= 64:
        parser.error("--workers must be between 1 and 64")
    minutes = args.duration_seconds // 60
    burst_sizes = args.burst_sizes or [1] * minutes
    if len(burst_sizes) != minutes or max(burst_sizes) > args.workers:
        parser.error("supply one burst size per minute, each no larger than the worker count")

    print("soak_stage=agents", flush=True)
    tokens = [token for _, token in test_agents(10)]
    total_per_minute = len(tokens) * args.requests_per_agent_per_minute
    if total_per_minute > 550:
        parser.error("total requests per minute must stay below the 600-request global gateway limit")

    all_latencies = []
    failures = []
    started = time.monotonic()

    print("soak_stage=requests", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        for minute, burst_size in enumerate(burst_sizes):
            batch_start = started + minute * 60
            intervals, start_lags, batch_failures = run_minute(
                executor, tokens, args.requests_per_agent_per_minute, minute, batch_start, burst_size
            )
            batch_latencies = [(end - start) * 1000 for start, end in intervals]
            failures.extend(batch_failures)
            all_latencies.extend(batch_latencies)
            batch_elapsed = max(0.001, time.monotonic() - batch_start)
            print(
                f"minute={minute + 1} completed={len(batch_latencies)}/{total_per_minute} "
                f"burst_size={burst_size} peak_in_flight={peak_overlap(intervals)} "
                f"req_per_sec={len(batch_latencies) / batch_elapsed:.2f} "
                f"p50_ms={percentile(batch_latencies, 0.50):.1f} "
                f"p95_ms={percentile(batch_latencies, 0.95):.1f} "
                f"start_lag_p95_ms={percentile(start_lags, 0.95):.1f} "
                f"start_lag_max_ms={max(start_lags, default=0):.1f}",
                flush=True,
            )

    report_summary(args, len(tokens), all_latencies, failures, time.monotonic() - started)


def run_minute(executor, tokens, requests_per_agent, minute, batch_start, burst_size):
    failures = []
    tasks = [
        (agent_index, request_index, token)
        for request_index in range(requests_per_agent)
        for agent_index, token in enumerate(tokens)
    ]
    interval = 60.0 / max(1, len(tasks))
    targets = {}
    # Group adjacent agents without changing their request budgets or the
    # minute's schedule. Each group has its own bounded rendezvous.
    for index in range(0, len(tasks), burst_size):
        target = batch_start + index * interval
        delay = target - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        group = tasks[index:index + burst_size]
        gate = threading.Barrier(len(group)) if len(group) > 1 else None
        for agent_index, request_index, token in group:
            request_id = f"soak-{minute}-{agent_index}-{request_index}"
            targets[executor.submit(send_request, token, request_id, gate)] = target

    intervals = []
    start_lags = []
    for future in concurrent.futures.as_completed(targets):
        try:
            start, end = future.result()
            intervals.append((start, end))
            start_lags.append(max(0, start - targets[future]) * 1000)
        except GatewayRefusal as error:
            failures.append(error.category)
        except Exception as error:  # surfaced with a bounded sample below
            failures.append(type(error).__name__)
    return intervals, start_lags, failures


def report_summary(args, agent_count, all_latencies, failures, elapsed):
    print("AegisOS gateway soak summary:")
    print(f"agents={agent_count}")
    print(f"duration_seconds={elapsed:.1f}")
    print(f"requests_per_agent_per_minute={args.requests_per_agent_per_minute}")
    print(f"requests_completed={len(all_latencies)}")
    print(f"requests_failed={len(failures)}")
    print(f"average_req_per_sec={len(all_latencies) / max(elapsed, 0.001):.2f}")
    if all_latencies:
        print(f"p50_ms={percentile(all_latencies, 0.50):.1f}")
        print(f"p95_ms={percentile(all_latencies, 0.95):.1f}")
        print(f"p99_ms={percentile(all_latencies, 0.99):.1f}")
        print(f"max_ms={max(all_latencies):.1f}")
    for failure in failures[:10]:
        print(f"failure={failure}")
    if failures:
        # A ten-error sample can miss dispatch refusals in a mixed run.
        print(f"dispatch_busy_count={failures.count('dispatch_busy')}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
