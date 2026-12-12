#!/usr/bin/env python3
"""Rate-limited, multi-minute AegisOS loopback gateway soak test."""

import argparse
import concurrent.futures
import json
import time

from gateway_test_support import request, test_agents


def send_request(token: str, request_id: str) -> float:
    body = json.dumps({
        "api_version": 1,
        "request_id": request_id,
        "operation": "system_info",
    })
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    started = time.monotonic()
    status, payload = request(body, headers, timeout=10)
    elapsed_ms = (time.monotonic() - started) * 1000
    if status != 200 or payload.get("status") != "ok":
        raise RuntimeError(f"unexpected gateway response: {status}")
    return elapsed_ms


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
    args = parser.parse_args()

    if args.duration_seconds < 60 or args.duration_seconds > 600 or args.duration_seconds % 60:
        parser.error("--duration-seconds must be a multiple of 60 between 60 and 600")
    if not 1 <= args.requests_per_agent_per_minute <= 55:
        parser.error("--requests-per-agent-per-minute must be between 1 and 55")
    if not 1 <= args.workers <= 64:
        parser.error("--workers must be between 1 and 64")

    print("soak_stage=agents", flush=True)
    tokens = [token for _, token in test_agents(10)]
    total_per_minute = len(tokens) * args.requests_per_agent_per_minute
    if total_per_minute > 550:
        parser.error("total requests per minute must stay below the 600-request global gateway limit")

    all_latencies = []
    failures = []
    started = time.monotonic()
    minutes = args.duration_seconds // 60

    print("soak_stage=requests", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        for minute in range(minutes):
            batch_start = started + minute * 60
            batch_latencies, batch_failures = run_minute(
                executor, tokens, args.requests_per_agent_per_minute, minute, batch_start
            )
            failures.extend(batch_failures)
            all_latencies.extend(batch_latencies)
            batch_elapsed = max(0.001, time.monotonic() - batch_start)
            print(
                f"minute={minute + 1} completed={len(batch_latencies)}/{total_per_minute} "
                f"req_per_sec={len(batch_latencies) / batch_elapsed:.2f} "
                f"p50_ms={percentile(batch_latencies, 0.50):.1f} "
                f"p95_ms={percentile(batch_latencies, 0.95):.1f}",
                flush=True,
            )

    report_summary(args, len(tokens), all_latencies, failures, time.monotonic() - started)


def run_minute(executor, tokens, requests_per_agent, minute, batch_start):
    failures = []
    tasks = [
        (agent_index, request_index, token)
        for request_index in range(requests_per_agent)
        for agent_index, token in enumerate(tokens)
    ]
    interval = 60.0 / max(1, len(tasks))
    futures = []
    for index, (agent_index, request_index, token) in enumerate(tasks):
        target = batch_start + index * interval
        delay = target - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        request_id = f"soak-{minute}-{agent_index}-{request_index}"
        futures.append(executor.submit(send_request, token, request_id))

    batch_latencies = []
    for future in concurrent.futures.as_completed(futures):
        try:
            batch_latencies.append(future.result())
        except Exception as error:  # surfaced with a bounded sample below
            failures.append(type(error).__name__)
    return batch_latencies, failures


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
        print(f"max_ms={max(all_latencies):.1f}")
    for failure in failures[:10]:
        print(f"failure={failure}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
