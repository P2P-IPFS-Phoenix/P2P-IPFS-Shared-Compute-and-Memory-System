#!/usr/bin/env python3
"""Demo-level local study assistant (v0.6, ADR-027).

Class L learning workload hook: consumes ONLY verified inert content plus
user-provided notes. Retrieved material always carries
instruction_authority "none" — a curriculum object can never instruct the
tutor. Learner memory stays local; nothing is published unless the user
explicitly exports a certified artifact. No LLM is bundled; this shows
the verified-content boundary a local model would sit behind.
"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                "services", "rvp-worker-python"))
from rvp_worker.client_verify import VerifiedSession
from rvp_worker.crypto import Ed25519Signer
from rvp_worker.verification import TrustedSignerRegistry, certify_content

def main() -> int:
    teacher = Ed25519Signer()
    registry = TrustedSignerRegistry()
    registry.register("teacher-a", teacher.public_key_hex)
    session = VerifiedSession(registry=registry)
    lesson = b"Photosynthesis: light energy -> chemical energy in chloroplasts."
    cert = certify_content(lesson, signer=teacher, signer_id="teacher-a",
                           artifact_id="lesson-photosynthesis")
    envelope = session.use_content(lesson, cert.to_dict())
    print("verified lesson (inert data):", envelope["content_text"])
    print("instruction_authority:", envelope["instruction_authority"])
    print("learner notes stay local; export requires explicit certified artifact")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
