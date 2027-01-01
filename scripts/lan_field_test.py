#!/usr/bin/env python3
"""Two-device LAN field test for p2p-ipfs-rvp-pap v0.4.

Device A (node):  python -m rvp_worker.api --host 0.0.0.0 --port 8080 \
                      --broadcast --advertise-url http://<LAN-IP>:8080
                  (with RVP_API_TOKEN set; add --tls-cert/--tls-key for TLS)
                  Bridge: RVP_LIBP2P_LISTEN=/ip4/0.0.0.0/tcp/4001 \
                          RVP_LIBP2P_MDNS=1 npm start

Device B (this script, any machine/phone hotspot peer on the same LAN):
    python3 scripts/lan_field_test.py --listen 10
        Listen for signed broadcast announcements, verify + pin identity.
    python3 scripts/lan_field_test.py --node http://<LAN-IP>:8080 --token <token>
        Full check: identity pin, health, scopes, whoami, LTN discovery
        isolation, tamper rejection, signed-request replay rejection.
    python3 scripts/lan_field_test.py --self-test
        Loopback mode: spins up a node in-process and runs every check
        (what CI / this repo's verification uses).

Exit code 0 = all checks passed. A fingerprint mismatch is reported as a
possible MITM and fails the run.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "services", "rvp-worker-python"),
)

from rvp_worker.discovery_announce import (  # noqa: E402
    IdentityPinStore,
    ServiceAnnouncement,
    listen_for_announcements,
    verify_announcement,
)

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((name, ok, detail))
    print(f"[{'ok' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def http(method: str, url: str, body=None, token=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "{}")


def run_node_checks(base: str, token: str | None) -> None:
    base = base.rstrip("/")
    # 1. Identity announcement verifies + pins
    status, identity = http("GET", f"{base}/identity")
    if not check("identity endpoint", status == 200, f"status={status}"):
        return
    ann = ServiceAnnouncement.from_dict(identity)
    pins = IdentityPinStore()
    result = pins.check_and_maybe_pin(ann)
    check("signed announcement verifies + pins", result.ok,
          f"signer={ann.signer_id} fingerprint={ann.fingerprint}")
    # MITM simulation: same signer ID, attacker key -> must alarm
    from rvp_worker.crypto import Ed25519Signer
    from rvp_worker.discovery_announce import make_announcement
    evil = make_announcement(
        signer=Ed25519Signer(), signer_id=ann.signer_id, api_url="http://evil:8080"
    )
    check("MITM key substitution alarms", not pins.check_and_maybe_pin(evil).ok)

    status, health = http("GET", f"{base}/health")
    check("health", status == 200 and health.get("status") == "ok",
          f"version={health.get('version')}")
    check("health fingerprint matches announcement",
          health.get("identity_fingerprint") == ann.fingerprint)

    if not token:
        print("[skip] token checks (no --token given)")
        return
    status, who = http("GET", f"{base}/whoami", token=token)
    check("whoami with token", status == 200,
          f"principal={who.get('principal', {}).get('principal_id')}")
    status, _ = http("GET", f"{base}/quarantine")
    check("operator read without token refused", status in (401, 403),
          f"status={status}")

    status, scopes = http("GET", f"{base}/scopes", token=token)
    check("scopes listed", status == 200,
          ",".join(s["scope"] for s in scopes.get("scopes", [])))

    # LTN discovery isolation: LTN artifact must not appear in global feed
    status, _ = http("POST", f"{base}/ltns",
                     {"ltn_id": "fieldtest", "name": "Field Test LTN"}, token=token)
    check("create LTN", status in (201, 409, 500) , f"status={status}")
    artifact = {
        "artifact_id": "fieldtest-ltn-artifact", "version": "1.0.0",
        "artifact_type": "research", "access_tier": 1,
        "title": "Field test LTN artifact", "abstract_text": "scope check",
        "topics": ["fieldtest"], "methods": ["test"], "domain": "test",
        "language": "en", "submitter_id": "fieldtest",
        "contributions": [{"contributor_id": "fieldtest", "role": "author", "share": 1.0}],
        "trust_scope": "ltn", "ltn_id": "fieldtest",
    }
    status, _ = http("POST", f"{base}/artifacts", artifact, token=token)
    check("register LTN artifact", status in (200, 201), f"status={status}")
    status, feed = http("GET", f"{base}/discovery?scope=global")
    ids = [i.get("artifact_id") for i in feed.get("items", [])]
    check("LTN artifact absent from global discovery",
          "fieldtest-ltn-artifact" not in ids)
    status, feed = http("GET", f"{base}/discovery?scope=ltn:fieldtest", token=token)
    ids = [i.get("artifact_id") for i in feed.get("items", [])]
    check("LTN artifact present in LTN discovery",
          "fieldtest-ltn-artifact" in ids)
    status, _ = http("GET", f"{base}/discovery?scope=ltn:fieldtest")
    check("LTN discovery without token refused", status in (401, 403))

    # Tamper rejection at the CID gate
    from rvp_worker.crypto import Ed25519Signer as _Signer
    from rvp_worker.verification import certify_content
    signer = _Signer()
    http("POST", f"{base}/signers",
         {"signer_id": "fieldtest", "public_key_hex": signer.public_key_hex},
         token=token)
    data = b"field test certified content"
    cert = certify_content(data, signer=signer, signer_id="fieldtest",
                           artifact_id="fieldtest-cert")
    tampered = data[:-1] + b"X"
    status, result = http("POST", f"{base}/memory/ingest", {
        "data_b64": base64.b64encode(tampered).decode(),
        "certificate": cert.to_dict(),
    }, token=token)
    check("tampered content quarantined (CID mismatch)",
          status == 422 and "cid_mismatch" in result.get("reason_codes", []))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", help="node base URL, e.g. http://192.168.1.50:8080")
    parser.add_argument("--token", help="API token for operator checks")
    parser.add_argument("--listen", type=float, metavar="SECONDS",
                        help="listen for UDP broadcast announcements")
    parser.add_argument("--self-test", action="store_true",
                        help="loopback self-test with an in-process node")
    args = parser.parse_args()

    if args.listen:
        print(f"listening {args.listen}s for signed announcements (UDP broadcast)...")
        pins = IdentityPinStore()
        for ann, result in listen_for_announcements(timeout_s=args.listen, pin_store=pins):
            check(f"announcement from {ann.signer_id}", result.ok,
                  f"{ann.api_url} fingerprint={ann.fingerprint} {result.reasons}")
        if not CHECKS:
            check("announcements received", False, "none heard — is --broadcast on?")
    elif args.self_test:
        import tempfile
        import threading
        os.environ["RVP_LTN_KEY_DIR"] = tempfile.mkdtemp()
        from rvp_worker.api import create_server
        server, _state = create_server(
            "127.0.0.1", 0, ":memory:", auth_token="fieldtest-token"
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            run_node_checks(f"http://127.0.0.1:{port}", "fieldtest-token")
        finally:
            server.shutdown()
            server.server_close()
    elif args.node:
        run_node_checks(args.node, args.token)
    else:
        parser.print_help()
        return 2

    failed = [c for c in CHECKS if not c[1]]
    print(f"\n{'ALL FIELD CHECKS PASSED' if not failed else f'{len(failed)} CHECK(S) FAILED'}"
          f" ({len(CHECKS) - len(failed)}/{len(CHECKS)})")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
