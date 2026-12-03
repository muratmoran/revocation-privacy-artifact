from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
start, *body, complete = rows
assert start["type"] == "start" and start["mode"] == "scored" and start["seed"] == 20261202
assert complete == {"type": "complete", "runs": 12}
assert start["runs"] == 12 and len(body) == 36
window = start["window_ns"]
assert (window, start["offset_ns"], start["cache_ms"]) == (125_000_000, 15_000_000, 250)
by_arm = defaultdict(Counter)
max_completion_ms = 0
for run in range(1, 13):
    plan, *arms = body[(run - 1) * 3:run * 3]
    assert plan["type"] == "plan" and plan["run"] == run
    labels = plan["labels"]
    assert Counter(labels) == {"status": 6, "no-status": 6, "empty": 12}
    assert sorted(plan["order"]) == ["cache", "direct"]
    for arm, row in zip(plan["order"], arms, strict=True):
        assert (row["type"], row["run"], row["arm"]) == ("arm", run, arm)
        proofs = {proof["slot"]: proof for proof in row["proofs"]}
        assert len(row["proofs"]) == len(proofs) == 12
        assert sorted(proofs) == [i for i, label in enumerate(labels) if label != "empty"]
        for slot, proof in proofs.items():
            assert proof["verified"] is True
            opening = slot * window
            assert opening + start["offset_ns"] <= proof["start_ns"] <= proof["end_ns"] < opening + window
            max_completion_ms = max(max_completion_ms, (proof["end_ns"] - opening) / 1_000_000)
        arrivals = row["origin_get_ns"]
        assert len(arrivals) == row["http_calls"]
        slots = set()
        for arrival in arrivals:
            slot = arrival // window
            assert 0 <= arrival < len(labels) * window and slot not in slots
            proof = proofs[slot]
            assert proof["start_ns"] <= arrival <= proof["end_ns"]
            slots.add(slot)
            by_arm[arm][labels[slot]] += 1
        if arm == "direct":
            assert len(slots) == 12
        by_arm[arm]["hits_without_get"] += 12 - len(slots)
assert 0 < by_arm["cache"]["hits_without_get"] < 144
print(json.dumps({"runs": 12, "proof_checks": 288, "windows_per_class_per_arm": 144,
                  "max_completion_ms_from_window_open": max_completion_ms,
                  "by_arm": by_arm}, indent=2))
