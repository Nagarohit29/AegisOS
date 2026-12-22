"""Summarize numeric timings from the isolated Windows soak, never raw logs."""

import sys
from collections import Counter

STORAGE_STAGES = ("segment_open", "segment_verify", "intent_flush", "intent_publish",
                  "record_flush", "commit_flush", "commit_publish")


def samples(stream):
    stores, pipes, routes, clients, connections, waits = [], [], [], [], [], []
    syncs, lookups, splits, guards = [], [], [], []
    groups = {b"soak_lookup_us": (lookups, 2),
              b"soak_lookup_split_us": (splits, 3),
              b"soak_lookup_guard_us": (guards, 4),
              b"soak_sync_us": (syncs, len(STORAGE_STAGES)),
              b"soak_wait_us": (waits, 3), b"soak_store_us": (stores, 4), b"soak_pipe_us": (pipes, 2), b"soak_route_us": (routes, 2),
              b"gateway_client_us": (clients, 7), b"gateway_connection_us": (connections, 6)}
    for line in stream:
        marker, _, values = line.rstrip(b"\r\n").partition(b"=")
        if marker not in groups:
            continue
        rows, width = groups[marker]
        fields = values.split(b" ")
        if len(fields) != width or not all(f.isdigit() and len(f) <= 12 for f in fields):
            raise ValueError("invalid timing record")
        if rows is splits and len(lookups) != len(splits) + 1:
            raise ValueError("unpaired lookup detail")
        if rows is guards and not (len(lookups) == len(splits) == len(guards) + 1):
            raise ValueError("unpaired lookup guard")
        rows.append(tuple(map(int, fields)))
    # Old builds only emit the original wait and authentication durations.
    # Never infer missing details or mix partial records with older ones.
    if splits:
        for index, (lookup, detail) in enumerate(zip(lookups, splits, strict=True)):
            if sum(detail) != lookup[0]:
                raise ValueError("inconsistent lookup durations")
            lookups[index] = lookup + detail
    if guards:
        for index, (lookup, guard) in enumerate(zip(lookups, guards, strict=True)):
            valid, held, output, gap = guard
            if valid not in (0, 1) or output > held or (not valid and (held or output or gap)):
                raise ValueError("inconsistent guard durations")
            lookups[index] = lookup + guard
    # Older timing builds only report the four outer durations. Never
    # attribute a partial set of new measurements to the wrong append.
    if syncs:
        for store, detail in zip(stores, syncs, strict=True):
            opened, verified, intent, published, record, commit, replaced = detail
            nested = (opened + verified, intent + published, record, commit + replaced)
            if any(part > total for part, total in zip(nested, store, strict=True)):
                raise ValueError("inconsistent storage durations")
    return stores, pipes, routes, clients, connections, waits, syncs, lookups


def report(stage, values):
    ordered = sorted(values)
    count = len(ordered)
    if count:
        print(f"soak_timing={stage} samples={count} p50_ms={ordered[count // 2] / 1000:.3f} "
              f"p95_ms={ordered[count * 95 // 100] / 1000:.3f} max_ms={ordered[-1] / 1000:.3f}")


def request_totals(rows):
    return [sum(a) + sum(b) for a, b in zip(rows[::2], rows[1::2], strict=True)]


def connection_summary(clients, connections):
    # The port is local to one TCP connection. Long runs may reuse a port.
    # Never pair ambiguous samples or print the port, request or exception.
    reasons = ("complete", "no_request", "deadline", "incomplete", "parse",
               "closed", "disconnect", "other")
    phases = ("complete", "connect", "send", "headers", "body")
    if any(port > 65535 or status > 599 or reason >= len(reasons) or queued + route > total
           for port, total, queued, route, status, reason in connections):
        raise ValueError("invalid connection metrics")
    if any(port > 65535 or status > 599 or phase >= len(phases)
           or max(connect, sent, received) > total
           for port, connect, sent, received, total, status, phase in clients):
        raise ValueError("invalid client metrics")
    exits = Counter(reasons[row[-1]] for row in connections)
    outcomes = Counter(phases[row[-1]] for row in clients)
    for label, counts in (("gateway_exit", exits), ("client_phase", outcomes)):
        for stage, count in sorted(counts.items()):
            print(f"{label}={stage} samples={count}")
    report("gateway_to_route", (row[2] for row in connections if row[4]))
    report("gateway_route", (row[3] for row in connections if row[4]))
    report("client_connect", (row[1] for row in clients if row[1]))
    report("client_total", (row[4] for row in clients))

    server_counts = Counter(row[0] for row in connections)
    client_counts = Counter(row[0] for row in clients)
    unique = {row[0]: row for row in connections
              if server_counts[row[0]] == client_counts[row[0]] == 1}
    matched = [row for row in clients if row[0] in unique]
    print(f"connection_pairs={len(matched)} unmatched_clients={len(clients) - len(matched)}")
    # Correlate one request at a time. The client clock and server clock
    # have independent origins, so compare durations only.
    slow = sorted(matched, key=lambda row: (row[-1] != 0, row[4]), reverse=True)
    for port, connect, sent, received, total, status, phase in slow[:3]:
        _, server, queued, route, reply, reason = unique[port]
        print(f"client_phase={phases[phase]} exit={reasons[reason]} "
              f"client_status={status} gateway_status={reply} total_us={total} "
              f"connected_us={connect} sent_us={sent} received_us={received} "
              f"gateway_us={server} before_route_us={queued} route_us={route}")
    # A readiness probe and the intentional timeout have no measured HTTP
    # client. Every measured response still needs a corresponding completion.
    # Compare counts for reused ports without claiming an exact timing pair.
    replies = Counter((row[0], row[4]) for row in connections if row[-1] == 0)
    expected = Counter((row[0], row[5]) for row in clients)
    return (bool(clients) and all(row[0] and row[5] >= 100 and not row[-1] for row in clients)
            and all(replies[key] >= count for key, count in expected.items()))


def storage_summary(stores, syncs):
    for column, name in enumerate(("prepare", "intent", "record", "commit")):
        report(name, (row[column] for row in stores))
    if not syncs:
        return
    for column, name in enumerate(STORAGE_STAGES):
        report(name, (row[column] for row in syncs))
    report("append", (sum(row) for row in stores))
    index = max(range(len(stores)), key=lambda i: sum(stores[i]))
    print(f"slowest_append_us={sum(stores[index])}", *(
        f"{name}_us={value}" for name, value in zip(STORAGE_STAGES, syncs[index], strict=True)))


def guard_summary(lookups):
    # A row describes the preceding owner. A gap can include idle time,
    # so only report a handoff if the waiter predates the release marker.
    report("lookup_hold", (row[6] for row in lookups if row[5]))
    report("lookup_output", (row[7] for row in lookups if row[5]))
    report("lookup_handoff", (row[8] for row in lookups if row[5] and row[2] > row[8]))

    # Walk backwards through just the longest slot wait. Each prior output
    # is at the end of its hold. Clip the oldest interval to the wait and
    # never bridge a missing predecessor. Durations have microsecond precision.
    index = max(range(len(lookups)), key=lambda i: lookups[i][2])
    remaining = slot = lookups[index][2]
    work = output = gaps = 0
    for i in range(index, -1, -1):
        valid, held, emit, gap = lookups[i][5:]
        if not valid or not remaining:
            break
        if remaining <= gap:
            # A wait that starts in an idle interval proves no handoff.
            break
        gaps += gap
        overlap = min(remaining - gap, held)
        output += min(emit, overlap)
        work += max(0, overlap - emit)
        remaining -= gap + overlap
    print(f"slowest_slot_us={slot} prior_work_us={work} prior_output_us={output} "
          f"between_holds_us={gaps} unobserved_us={remaining}")


def lookup_summary(lookups):
    # Do not associate rows with a particular client. Authenticated and
    # rejected requests can both reach the initial agent directory lookup.
    report("lookup_wait", (row[0] for row in lookups))
    report("agent_lookup", (row[1] for row in lookups))
    if not lookups or len(lookups[0]) == 2:
        return
    for column, name in enumerate(("lookup_slot_wait", "lookup_prepare", "lookup_worker_start"), 2):
        report(name, (row[column] for row in lookups))
    wait, auth, slot, prepare, worker = max(lookups, key=lambda row: row[0])[:5]
    print(f"slowest_lookup_wait_us={wait} slot_us={slot} prepare_us={prepare} "
          f"worker_start_us={worker} agent_lookup_us={auth}")
    if len(lookups[0]) == 9:
        guard_summary(lookups)


def summarize(stream, expected, *, require_connections=False):
    stores, pipes, routes, clients, connections, waits, syncs, lookups = samples(stream)
    lookup_summary(lookups)
    valid = True
    if require_connections or clients or connections:
        valid = connection_summary(clients, connections)
        # The listener readiness probe may close with no HTTP request.
        valid = valid and len(clients) == expected and all(row[5] == 200 for row in clients)
        valid = valid and sum(row[-1] == 0 and row[4] == 200 for row in connections) == expected
        valid = valid and all(row[-1] in (0, 1) for row in connections)
    storage_summary(stores, syncs)
    if lookups and len(lookups) != expected:
        valid = False
    for rows, names in (
        (waits, ("before_queue", "dispatch_queue", "worker_wait")),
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
    return valid


def main(args, stream):
    try:
        if len(args) == 2 and args[0] == "--storage":
            stores, _, _, _, _, _, syncs, _ = samples(stream)
            storage_summary(stores, syncs)
            complete = bool(syncs) and len(stores) == int(args[1])
        elif args == ["--connections"]:
            _, pipes, routes, clients, connections, waits, _, lookups = samples(stream)
            lookup_summary(lookups)
            # Preserve partial evidence when the child exits on a timeout.
            # Each pipe sample is one append, not an entire HTTP request.
            report("before_queue", (row[0] for row in waits))
            report("dispatch_queue", (row[1] for row in waits))
            report("worker_wait", (row[2] for row in waits))
            report("pipe_connect", (row[0] for row in pipes))
            report("pipe_exchange", (row[1] for row in pipes))
            # Installed service runs do not expose storage timings. The
            # gateway still distinguishes admission/queueing from dispatch.
            report("before_dispatch", (row[0] for row in routes))
            report("dispatch", (row[1] for row in routes))
            complete = connection_summary(clients, connections)
        elif len(args) == 2 and args[0] == "--with-connections":
            complete = summarize(stream, int(args[1]), require_connections=True)
        else:
            (expected,) = args
            complete = summarize(stream, int(expected))
    except (OSError, ValueError):
        complete = False
    if complete:
        return 0
    print("soak_timings_incomplete=true")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], sys.stdin.buffer))
