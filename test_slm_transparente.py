"""Optional CPU integration for the same Qwen path used by the deployed API."""

import time
from pathlib import Path

import pytest

from services import slm_client
from services.slm_explanation import build_explanation_context, validate_slm_output


def test_qwen_selects_verified_evidence_within_response_budget():
    if not Path(slm_client.MODEL_PATH).is_file():
        pytest.skip('Qwen GGUF unavailable (set SLM_MODEL_LOCAL_PATH to run this integration)')
    pytest.importorskip('llama_cpp')
    context = build_explanation_context(
        is_phishing=True,
        risk_score=0.95,
        intent='solicitar_credenciales',
        evidence=[
            {
                'evidence_id': 'content.credential_disclosure_request',
                'text': 'El mensaje solicita entregar credenciales de acceso.',
                'source': 'observed_signal',
            },
            {
                'evidence_id': 'slot.urgencia',
                'text': 'El mensaje exige una acción antes de las 18 horas.',
                'source': 'observed_signal',
            },
        ],
    )
    slm_client.get_slm_instance()

    start = time.monotonic()
    output = slm_client.generate_slm_explanation(context)
    elapsed = time.monotonic() - start

    assert output is not None, f'Qwen used fallback after {elapsed:.2f} s'
    explanation = validate_slm_output(output, context)
    assert explanation.reasons
    assert elapsed < slm_client.SLM_TIME_BUDGET_SECONDS
    print(f'Qwen returned a validated explanation in {elapsed:.2f} s')
