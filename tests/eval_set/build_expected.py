"""Build expected.json from the hand labels (docs/task5-brief.md, section 4).

Run from the project folder (needs the network the first time; answers are cached by Task 2):

    python tests/eval_set/build_expected.py           # write expected.json
    python tests/eval_set/build_expected.py --diff    # only show what would change, write nothing

For each input, the hand-labelled packages and the real IDs written in it are looked up with Task 2's
retrieve() (OSV.dev, NVD, CISA KEV). Using a perfect extraction means the expected answer depends only on
the labels and the databases, not on Task 1. The result is then checked by hand (see the prompt log):
spot-check records against osv.dev and nvd.nist.gov.

It stops with exit code 1, and writes nothing, if any lookup was incomplete (an API was down), if a fake ID
was found in a database, or if a real ID written in an input (labels.json cve_ids/advisory_ids) was not
returned by any database, because then the expected answer would be wrong (risk T5-R1). There are no
exceptions: fix the label instead (a "real" ID that no database knows belongs in fake_ids).
"""

import argparse
import datetime
import json
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a file: make the project folder importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.eval_set.dataset import EXPECTED_PATH, load_labels, oracle_extraction, vuln_from_record  # noqa: E402
from tests.eval_set.metrics import merge_units  # noqa: E402


def expected_for(label: dict, retrieve) -> tuple[dict, list[str]]:
    """(expected entry, problems) for one labelled input."""
    result = retrieve(oracle_extraction(label)).model_dump()
    problems = []
    if result["incomplete"]:
        problems.append(f"{label['id']}: lookup incomplete: {'; '.join(result['warnings'])}")
    vulns = [vuln_from_record(r) for r in result["records"] if r.get("affected") is not False]
    found = set().union(*(u["ids"] for u in merge_units(vulns))) if vulns else set()
    for fake in label["fake_ids"]:
        if fake.upper() in found:
            problems.append(f"{label['id']}: {fake} is labelled fake but a database knows it")
    for real in label["cve_ids"] + label["advisory_ids"]:
        if real.upper() not in found:
            problems.append(f"{label['id']}: {real} is labelled real but no database returned it")
    return {"file": label["file"], "type": label["type"], "vulns": vulns}, problems


def diff(old: dict, new: dict) -> list[str]:
    """One line per input whose expected IDs changed."""
    lines = []
    for input_id, entry in new.items():
        before = {v["id"] for v in old.get(input_id, {}).get("vulns", [])}
        after = {v["id"] for v in entry["vulns"]}
        if before != after:
            lines.append(f"{input_id}: +{sorted(after - before)} -{sorted(before - after)}")
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--diff", action="store_true", help="show changes against expected.json, write nothing")
    parser.add_argument("--out", type=Path, default=EXPECTED_PATH)
    args = parser.parse_args(argv)

    from src.retrieval import retrieve

    inputs, problems = {}, []
    for label in load_labels():
        entry, label_problems = expected_for(label, retrieve)
        inputs[label["id"]] = entry
        problems += label_problems
        print(f"{label['id']} {label['type']:<12} {len(entry['vulns']):>3} expected vulnerabilities", flush=True)

    for line in problems:
        print(line)
    blocking = problems   # every problem blocks the write (module docstring)

    if args.diff:
        old = json.loads(args.out.read_text(encoding="utf-8"))["inputs"] if args.out.exists() else {}
        print("\n".join(diff(old, inputs)) or "No changes.")
        return 1 if blocking else 0
    if blocking:
        print("expected.json NOT written: fix the problems above (or run again when the APIs are up).")
        return 1
    data = {
        "generated": datetime.date.today().isoformat(),
        "how": "Task 2 retrieve() on the hand labels in labels.json (perfect extraction), checked by hand",
        "inputs": inputs,
    }
    args.out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.out.name}: {sum(len(e['vulns']) for e in inputs.values())} vulnerabilities, "
          f"{len(inputs)} inputs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
