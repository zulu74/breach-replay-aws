#!/usr/bin/env python3
"""Run one or all breach replay scenarios against the deployed sandbox stack and write
a scorecard result file per run.

Usage:
    python -m harness.runner --list
    python -m harness.runner --all
    python -m harness.runner identity-admin-privilege-grant capital-one-imds-credential-exfil

Safety: refuses to run unless the caller's AWS credentials belong to the account named
in BR_SANDBOX_ACCOUNT (see `harness.common.assert_sandbox`). Every scenario cleans up
after itself; a failed cleanup is reported, never silently swallowed.
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback

from attacks import ALL, BY_ID
from attacks.base import ScenarioContext
from common.config import Config
from common.store import DetectionStore
from harness import measure
from harness.common import Env, SafetyError, account_id, assert_sandbox, client, log, mask, utcnow

DETECT_TIMEOUT_S = 600   # CloudTrail -> EventBridge delivery is usually fast but can lag several minutes
RESOLVE_TIMEOUT_S = 180


def build_clients(env: Env) -> dict:
    return {svc: client(env, svc) for svc in ("iam", "s3", "cloudtrail", "guardduty", "sts")}


def run_one(scn, env: Env, clients: dict, store: DetectionStore, sts_account: str) -> dict:
    log(f"\n=== {scn.id}: {scn.title} ===")
    ctx = ScenarioContext(env=env, clients=clients, started=utcnow())
    info: dict = {}
    try:
        log("[1/3] running the real attack step...")
        info = scn.run(ctx) or {}
        if info.get("outcome") == "skipped":
            log(f"  skipped: {info.get('notes')}")
        else:
            for n in info.get("notes", []):
                log(f"  {n}")
            log(f"[2/3] waiting up to {DETECT_TIMEOUT_S}s for the pipeline to detect it...")
            det = measure.wait_for_detection(store, scn.detection_key, ctx.started, DETECT_TIMEOUT_S)
            if det:
                log(f"  detected: {det['detection_id']} at {det.get('detected_at')}")
                log(f"[3/3] waiting up to {RESOLVE_TIMEOUT_S}s for the responder to finish...")
                det = measure.wait_for_resolution(store, det["detection_id"], RESOLVE_TIMEOUT_S)
                log(f"  outcome: {measure.outcome_of(det)} ({(det.get('remediation') or {}).get('status')})")
            else:
                log("  NOT detected within the timeout.")
            result = measure.build_result(scn, ctx.started, det, info, sts_account, env.region)
            return result
    except Exception as exc:  # noqa: BLE001
        log(f"  scenario run raised: {type(exc).__name__}: {exc}")
        traceback.print_exc(file=sys.stderr)
        info = {**info, "outcome": "error", "notes": info.get("notes", []) + [f"{type(exc).__name__}: {exc}"]}
        return measure.build_result(scn, ctx.started, None, info, sts_account, env.region)
    finally:
        log("cleaning up...")
        try:
            scn.cleanup(ctx)
            log("  cleanup OK")
        except Exception as exc:  # noqa: BLE001
            log(f"  CLEANUP FAILED: {type(exc).__name__}: {exc}. You may need to remove resources by hand "
                f"(state: {json.dumps({k: v for k, v in ctx.state.items()}, default=str)}).")
    return measure.build_result(scn, ctx.started, None, {"outcome": "skipped", "notes": info.get("notes", [])},
                                sts_account, env.region)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("scenarios", nargs="*", help="scenario ids to run (default: nothing unless --all)")
    p.add_argument("--all", action="store_true", help="run every scenario in order")
    p.add_argument("--list", action="store_true", help="list scenario ids and exit")
    args = p.parse_args(argv)

    if args.list:
        for s in ALL:
            print(f"{s.id:40s} {s.detection_key:28s} {s.title}")
        return 0

    env = Env.from_environ()
    if not env.table or not env.canary_bucket:
        log("BR_TABLE / BR_CANARY_BUCKET are not set. Run: tofu output harness_env   (then paste it)")
        return 2

    sts_account = account_id(env)
    try:
        assert_sandbox(env, sts_account)
    except SafetyError as e:
        log(str(e))
        return 3
    log(f"Sandbox account confirmed: {mask(sts_account)}. Region: {env.region}.")

    targets = ALL if args.all else [BY_ID[i] for i in args.scenarios if i in BY_ID]
    unknown = [] if args.all else [i for i in args.scenarios if i not in BY_ID]
    if unknown:
        log(f"Unknown scenario id(s): {unknown}. Use --list to see valid ids.")
        return 2
    if not targets:
        p.print_help()
        return 2

    cfg = Config.from_env()  # only used for table_name below
    store = DetectionStore(env.table)
    clients = build_clients(env)

    results = []
    for scn in targets:
        results.append(run_one(scn, env, clients, store, sts_account))

    from pathlib import Path
    from harness.common import RESULTS_DIR
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(RESULTS_DIR) / f"run-{stamp}.json"
    out_path.write_text(json.dumps(results, indent=2))
    log(f"\nWrote {len(results)} result(s) to {out_path}")

    failed = [r for r in results if r["outcome"] in ("missed", "containment_failed", "error")]
    if failed:
        log(f"{len(failed)} scenario(s) did not end cleanly: "
            f"{[(r['scenario'], r['outcome']) for r in failed]}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
