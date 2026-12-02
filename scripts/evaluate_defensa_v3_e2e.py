"""Replay the 1202A E2E inputs locally against the packaged classifier."""

import json
from pathlib import Path

from schemas import EmailPayloadSchema
from services.analyzer import analyze_email


FIXTURE = Path(__file__).resolve().parents[1] / "data" / "defensa_v3_e2e.json"
SYNTHETIC_GMAIL_ADDRESS = "phisharg-e2e-fixture@gmail.com"


def outlook_payload(payload: dict, *, mismatched_reply_to: bool = False) -> dict:
    """Use representative Outlook transport features with a synthetic Gmail sender."""
    return {
        **payload,
        "metadata": {
            **payload["metadata"],
            "remitente_nombre": "",
            "remitente_email": SYNTHETIC_GMAIL_ADDRESS,
        },
        "security_features": {
            **payload["security_features"],
            "spf_result": "pass",
            "dkim_result": "pass",
            "has_headers": True,
            "return_path": SYNTHETIC_GMAIL_ADDRESS,
            "from_reply_to_match": (
                payload["security_features"]["from_reply_to_match"] and not mismatched_reply_to
            ),
        },
    }


def main() -> int:
    cases = json.loads(FIXTURE.read_text(encoding="utf-8"))
    profiles = {
        "API simulada original": lambda payload: payload,
        "Outlook / Gmail": outlook_payload,
        "Outlook / Gmail con discrepancia de Reply-To": lambda payload: outlook_payload(
            payload, mismatched_reply_to=True
        ),
    }
    all_profiles_pass = True
    for name, profile in profiles.items():
        true_positives = 0
        false_positives = 0
        for case in cases:
            payload = EmailPayloadSchema.model_validate(profile(case["payload"]))
            result = analyze_email(payload, quick=True)
            expected = case["expected"]
            actual = result.is_phishing
            true_positives += expected and actual
            false_positives += not expected and actual
            decision = result.decision_source
            score = result.risk_score
            outcome = "TP" if expected and actual else "FN" if expected else "FP" if actual else "TN"
            print(f"{name} | {case['id']} | {outcome} | {score:.4f} | {decision}")
        print(f"{name} | {true_positives}/18 phishing detectados | {false_positives}/12 FP")
        all_profiles_pass = all_profiles_pass and true_positives >= 17 and false_positives == 0
    return 0 if all_profiles_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
