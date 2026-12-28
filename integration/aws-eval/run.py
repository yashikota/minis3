"""Run the S3 tests of aws/aws-emulator-evaluation-suite against minis3 and count them.

Each test gets a fresh minis3. Failing tests do not fail this script; it exits
non-zero only when nothing passed, which means the harness itself is broken.
"""

import argparse
import concurrent.futures
import json
import os
import queue
import resource
import socket
import subprocess
import tempfile
import time
from pathlib import Path

SERVER_MEMORY_BYTES = 4 << 30
# Negative-delivery checks can include several consecutive 60s waits.
BEHAVIORAL_BUDGET_SECONDS = 240
# The upstream runner gives real-time tests 600 seconds by default. Its outer
# watchdog must also allow time for cleanup and writing the report.
REAL_TIME_BUDGET_SECONDS = 600
RUNNER_OVERHEAD_SECONDS = 60
# Exit codes of `fidelity-tests-runner run`.
VERDICTS = {0: "passed", 11: "failed", 12: "error"}


def limit_memory():
    resource.setrlimit(resource.RLIMIT_DATA, (SERVER_MEMORY_BYTES, SERVER_MEMORY_BYTES))


def wait_for(port):
    for _ in range(500):
        try:
            socket.create_connection(("127.0.0.1", port), 0.1).close()
            return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"minis3 did not listen on port {port}")


def test_timeout_seconds(row):
    real_time = row["kind"] == "behavioral" and "timing:real-time" in row["labels"]
    budget = REAL_TIME_BUDGET_SECONDS if real_time else BEHAVIORAL_BUDGET_SECONDS
    return budget + RUNNER_OVERHEAD_SECONDS


def behavioral_args(row):
    if row["kind"] != "behavioral":
        return []
    args = ["--s3-website-url", "https://{host}:{port}/.website/{bucket}"]
    if "timing:real-time" not in row["labels"]:
        args.extend(["--timeout", str(BEHAVIORAL_BUDGET_SECONDS)])
    return args


def local_certificate(directory):
    """Trust only this run's loopback certificate. Never publish its private key."""
    cert, key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-sha256", "-days", "2", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost,DNS:*.localhost",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, stderr=subprocess.PIPE)
    return cert, key


def endpoint_host(row):
    # S3 Control adds an account label to its host. IP literals cannot
    # represent those names, so use the loopback DNS suffix for these clients.
    if any(op.startswith("s3control:") for op in row.get("operations", ())):
        return "localhost"
    return "127.0.0.1"


def run_test(args, row, ports):
    port = ports.get()
    server = subprocess.Popen(
        [args.minis3, "-port", str(port), "-tls-allow-http",
         "-tls-cert", str(args.cert), "-tls-key", str(args.key)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        preexec_fn=limit_memory,
    )
    try:
        wait_for(port)
        report = args.out / "reports" / (row["id"].replace("/", "_") + ".json")
        with tempfile.TemporaryDirectory() as home:
            try:
                code = subprocess.run(
                    [
                        args.runner, "run", row["path"],
                        "--endpoint", f"https://{endpoint_host(row)}:{port}",
                        "--ca-bundle", str(args.cert),
                        *behavioral_args(row),
                        "--auth", "off",
                        "--emulator-home", home,
                        "--report", str(report),
                    ],
                    cwd=args.suite,
                    capture_output=True,
                    timeout=test_timeout_seconds(row),
                ).returncode
            except subprocess.TimeoutExpired:
                return "timeout", report
        return VERDICTS.get(code, "not_scored"), report
    finally:
        server.kill()
        server.wait()
        ports.put(port)


def wire_steps(report):
    """The (passed, total) steps of one wire test report."""
    try:
        score = json.loads(report.read_text())["fixture"]["score"]
        return score["passed"], score["total"]
    except (OSError, ValueError, KeyError):
        return 0, 0


def write_badge(summary, path):
    # Count whole cases, including timeouts and errors in the denominator.
    passed, total = summary["passed"], summary["total"]
    if not 0 <= passed <= total or total == 0:
        raise ValueError("invalid AWS evaluation counts")
    badge = {
        "schemaVersion": 1,
        "label": "AWS " + summary["kind"].capitalize(),
        "message": f"{passed / total:.2%} ({passed}/{total})",
        "color": "brightgreen" if passed == total else "yellow" if passed else "red",
    }
    path.write_text(json.dumps(badge, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("wire", "behavioral"))
    parser.add_argument("--suite", type=Path, required=True, help="suite checkout")
    parser.add_argument("--minis3", type=os.path.abspath, required=True, help="minis3 binary")
    parser.add_argument("--out", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    args.suite = args.suite.resolve()
    args.runner = str(args.suite / ".venv/bin/fidelity-tests-runner")

    manifest = (args.suite / "manifest.jsonl").read_text().splitlines()
    rows = [json.loads(line) for line in manifest]
    rows = [r for r in rows if r["service"] == "s3" and r["kind"] == args.kind]

    (args.out / "reports").mkdir(parents=True, exist_ok=True)
    ports = queue.Queue()
    for i in range(args.workers):
        ports.put(19100 + i)
    with tempfile.TemporaryDirectory() as directory:
        args.cert, args.key = local_certificate(directory)
        with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
            results = list(pool.map(lambda row: run_test(args, row, ports), rows))

    verdicts = {row["id"]: verdict for row, (verdict, _) in zip(rows, results)}
    counts = {name: 0 for name in (*VERDICTS.values(), "timeout", "not_scored")}
    for verdict in verdicts.values():
        counts[verdict] += 1
    summary = {"kind": args.kind, "total": len(rows), "skipped": 0, **counts}
    if args.kind == "wire":
        steps = [wire_steps(report) for _, report in results]
        summary["steps_passed"] = sum(passed for passed, _ in steps)
        summary["steps_total"] = sum(total for _, total in steps)

    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (args.out / "passed.txt").write_text(
        "".join(f"{i}\n" for i, v in sorted(verdicts.items()) if v == "passed")
    )
    (args.out / "verdicts.json").write_text(json.dumps(verdicts, indent=1, sort_keys=True))
    write_badge(summary, args.out / "badge.json")
    print(json.dumps(summary))
    if counts["passed"] == 0:
        raise SystemExit("no test passed: the harness is broken")


if __name__ == "__main__":
    main()
