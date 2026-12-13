"""Summarize numeric timings from the isolated Windows soak, never raw logs."""

import sys
from pathlib import Path


def samples(path, prefix, width):
    rows = []
    with path.open("rb") as stream:
        for line in stream:
            if not line.startswith(prefix):
                continue
            fields = line[len(prefix):].rstrip(b"\r\n").split(b" ")
            if len(fields) != width or not all(f.isdigit() and len(f) <= 12 for f in fields):
                raise ValueError("invalid timing record")
            rows.append(tuple(map(int, fields)))
    return rows


def report(stage, values):
    ordered = sorted(values)
    count = len(ordered)
    if count:
        print(f"soak_timing={stage} samples={count} p50_ms={ordered[count // 2] / 1000:.3f} "
              f"p95_ms={ordered[count * 95 // 100] / 1000:.3f} max_ms={ordered[-1] / 1000:.3f}")


def request_totals(rows):
    return [sum(a) + sum(b) for a, b in zip(rows[::2], rows[1::2], strict=True)]


def summarize(broker, gateway, expected):
    stores = samples(broker, b"soak_store_us=", 4)
    pipes = samples(gateway, b"soak_pipe_us=", 2)
    routes = samples(gateway, b"soak_route_us=", 2)
    for rows, names in (
        (stores, ("prepare", "intent", "record", "commit")),
        (pipes, ("connect", "exchange")),
        (routes, ("before_dispatch", "dispatch")),
    ):
        for column, name in enumerate(names):
            report(name, (row[column] for row in rows))

    # A fresh single-gateway run serializes dispatch. Every successful read
    # makes exactly two calls to the only broker, in the same order.
    if expected <= 0 or len(routes) != expected or len(pipes) != 2 * expected or len(stores) != len(pipes):
        return False
    if any(sum(row) > pipe[1] + 1 for row, pipe in zip(stores, pipes, strict=True)):
        return False
    store_totals = request_totals(stores)
    pipe_totals = request_totals(pipes)
    if any(total > route[1] + 1 for total, route in zip(pipe_totals, routes, strict=True)):
        return False
    report("store_per_request", store_totals)
    report("pipe_outside_store", (max(0, p - s) for p, s in zip(pipe_totals, store_totals, strict=True)))
    report("dispatch_outside_pipe", (max(0, r[1] - p) for r, p in zip(routes, pipe_totals, strict=True)))
    # Percentiles are not additive. Break down the same slowest dispatch.
    index = max(range(expected), key=lambda i: routes[i][1])
    print(f"slowest_dispatch_ms={routes[index][1] / 1000:.3f} "
          f"pipe_including_store_ms={pipe_totals[index] / 1000:.3f} "
          f"store_ms={store_totals[index] / 1000:.3f}")
    return True


def main(args):
    try:
        broker, gateway, expected = args
        complete = summarize(Path(broker), Path(gateway), int(expected))
    except (OSError, ValueError):
        complete = False
    if complete:
        return 0
    print("soak_timings_incomplete=true")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
