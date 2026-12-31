"""Bounded cleanup and absence checks for explicitly owned harness resources."""

import json
import subprocess
from pathlib import Path


def cleanup_owned_resources(steps, evidence_path, *, cwd, env=None, timeout=60,
                            primary_error=None):
    records = []

    def command(arguments):
        try:
            result = subprocess.run(arguments, cwd=cwd, env=env, capture_output=True,
                                    text=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"error": type(exc).__name__}
        return {"returncode": result.returncode, "output": result.stdout.strip()}

    for name, removal, inspections in steps:
        removed = command(removal)
        checks = [command(arguments) for arguments in inspections]
        absent = bool(checks) and all(check.get("returncode") == 0 and not check["output"]
                                      for check in checks)
        records.append({"resource": name, "removal": removed,
                        "inspections": checks, "absent": absent})
    evidence = {"cleanup_verified": all(record["absent"] for record in records),
                "resources": records}
    path = Path(evidence_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        if not evidence["cleanup_verified"]:
            raise RuntimeError("harness_cleanup_unconfirmed:" + str(path))
    except (OSError, RuntimeError) as exc:
        if primary_error is None:
            raise
        primary_error.add_note("harness cleanup evidence failure: " + type(exc).__name__ +
                               "; evidence=" + str(path))
    return evidence
