#!/usr/bin/env python3
"""Rate-limited, multi-minute AegisOS loopback gateway soak test."""

import argparse
import concurrent.futures
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path


def read_token(path: Path) -> str:
    text = path.read_text(encoding="utf-8-sig")
    token = next((line.strip() for line in text.splitlines()
                  if re.fullmatch(r"[0-9a-f]{64}", line.strip())), None)
    if not token:
        raise ValueError(f"no one-time token found in enrollment output: {path}")
    return token


def send_request(url: str, token: str, request_id: str) -> float:
    body = json.dumps({
        "api_version": 1,
        "request_id": request_id,
        "operation": "system_info",
    }).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            status = response.status
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {error.code}: {detail}") from error
    elapsed_ms = (time.monotonic() - started) * 1000
    if status != 200 or payload.get("status") != "ok":
        raise RuntimeError(f"unexpected gateway response: {status} {payload}")
    return elapsed_ms


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * fraction))]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--token-files", nargs="+", required=True, type=Path)
    parser.add_argument("--url", default="http://127.0.0.1:37652/v1/operations")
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

    tokens = [read_token(path) for path in args.token_files]
    total_per_minute = len(tokens) * args.requests_per_agent_per_minute
    if total_per_minute > 550:
        parser.error("total requests per minute must stay below the 600-request global gateway limit")

    all_latencies = []
    failures = []
    started = time.monotonic()
    minutes = args.duration_seconds // 60

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        for minute in range(minutes):
            batch_start = started + minute * 60
            tasks = [
                (agent_index, request_index, token)
                for request_index in range(args.requests_per_agent_per_minute)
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
                futures.append(executor.submit(send_request, args.url, token, request_id))

            batch_latencies = []
            for future in concurrent.futures.as_completed(futures):
                try:
                    batch_latencies.append(future.result())
                except Exception as error:  # surfaced with a bounded sample below
                    failures.append(str(error))

            all_latencies.extend(batch_latencies)
            batch_elapsed = max(0.001, time.monotonic() - batch_start)
            print(
                f"minute={minute + 1} completed={len(batch_latencies)}/{len(tasks)} "
                f"req_per_sec={len(batch_latencies) / batch_elapsed:.2f} "
                f"p50_ms={percentile(batch_latencies, 0.50):.1f} "
                f"p95_ms={percentile(batch_latencies, 0.95):.1f}",
                flush=True,
            )

    elapsed = time.monotonic() - started
    print("AegisOS gateway soak summary:")
    print(f"agents={len(tokens)}")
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
