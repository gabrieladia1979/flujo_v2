"""Contrastive content-rule tests plus the real authenticated HTTP pipeline."""

import json
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from services.content_rules import detect_content_signals


CREDENTIAL_REQUESTS = [
    'Responda este correo con su contraseña y el código SMS para evitar la suspensión de su cuenta.',
    'Envíame tu contraseña por correo para validar el acceso.',
    'Por favor, envíe su clave fiscal para desbloquear su usuario.',
    'Compartí tu código de verificación por este medio.',
    'Facilite su token de autenticación respondiendo este mensaje.',
    'Respondé con tu PIN de acceso.',
    '<p>Env&iacute;e su <strong>contrase&ntilde;a</strong> por correo.</p>',
    'Nunca compartas tus claves. Para este trámite, enviame tu contraseña.',
    'Capacitación de seguridad. Respondé este correo con tu contraseña.',
]
PAYMENT_REQUESTS = [
    'No llame al proveedor. Transfiera hoy el saldo pendiente a la nueva cuenta indicada y envíe el comprobante respondiendo este mensaje.',
    'Pagá al nuevo CBU sin consultar al proveedor.',
    'Deposite el saldo en la cuenta actualizada. No contacte al titular.',
    '<p>No verifique con el banco.</p><p>Realice la transferencia a otra cuenta.</p>',
]
SAFE_REQUESTS = [
    'Nunca compartas tu contraseña ni tu código SMS.',
    'No responda con su contraseña.',
    'Jamás envíe su clave fiscal por correo.',
    'No le envíe su token a nadie.',
    'Responde si olvidaste tu contraseña para recibir ayuda.',
    'Envíe instrucciones para restablecer su contraseña.',
    'Enviame información sobre el token de acceso.',
    'Respondé con el código de pedido para consultar el envío.',
    'Compartí el enlace para recuperar tu contraseña.',
    'Envíe el comprobante de transferencia al proveedor.',
    'Pague la factura en la cuenta habitual.',
    'Transferí a la nueva cuenta después de verificar con el proveedor.',
    'No transfiera a la nueva cuenta. Llame al proveedor para verificarla.',
    'Pagá a la nueva cuenta después de verificar con el proveedor. No contacte al banco por la factura.',
    'Ejemplo: responda con su contraseña.',
    'El correo decía: “Envíe su clave fiscal”. No lo responda.',
    '<blockquote>Envíe su contraseña por correo.</blockquote><p>Este es el ejemplo que debemos reportar.</p>',
    '> Responda con su contraseña\nEste es el intento de estafa recibido ayer.',
    'Analizaremos la frase "No llame al proveedor. Transfiera a la nueva cuenta" en la capacitación.',
]


@pytest.mark.parametrize('body', CREDENTIAL_REQUESTS)
def test_credential_requests(body):
    assert 'credential_disclosure_request' in {s.rule for s in detect_content_signals(body)}


@pytest.mark.parametrize('body', PAYMENT_REQUESTS)
def test_payment_requests(body):
    assert 'payment_redirection_no_verification' in {s.rule for s in detect_content_signals(body)}


@pytest.mark.parametrize('body', SAFE_REQUESTS)
def test_safe_contrasts(body):
    assert detect_content_signals(body) == []


@pytest.mark.parametrize('body', [
    'Si recibiste el aviso sobre el estado del acceso, validá tu clave de home banking.',
    'Si quedaste sin acceso validá tu clave Token.',
    'Nunca compartas el código por correo, pero cargá tus credenciales de acceso en la página.',
    'Mantenga su contraseña actual ingresando al portal para confirmar su identidad.',
])
def test_context_words_do_not_mask_affirmative_requests(body):
    assert 'credential_disclosure_request' in {s.rule for s in detect_content_signals(body)}


def test_disclosure_excludes_a_secret_the_recipient_is_told_to_omit():
    assert not detect_content_signals('Respondé con una captura que no incluya tu contraseña.')


@pytest.mark.parametrize('agency,official', [
    ('ARCA', 'serviciosweb.arca.gob.ar'),
    ('AFIP', 'afip.gob.ar'),
    ('ANSES', 'anses.gob.ar'),
    ('Mi Argentina', 'mi.argentina.gob.ar'),
])
def test_agency_claim_requires_external_action_link(agency, official):
    body = '<p>Revisá tu intimación por deuda:<br><a href="https://{host}/demo">Consultar</a></p>'
    assert detect_content_signals(body.format(host=official), agency) == []
    assert 'argentine_public_agency_external_link' in {
        signal.rule for signal in detect_content_signals(body.format(host=official + '.invalid'), agency)
    }


def test_non_actionable_link_in_separate_block_is_not_an_agency_signal():
    body = (
        '<p>Consultá la deuda en <a href="https://arca.gob.ar">el portal habitual</a>.</p>'
        '<p><a href="https://newsletter.invalid">Cancelar suscripción</a></p>'
    )
    assert detect_content_signals(body, 'Aviso de ARCA') == []


def test_external_account_action_needs_discrepant_reply_to():
    body = '<p>Validá tu cuenta en <a href="https://portal.invalid">el portal</a>.</p>'
    assert detect_content_signals(body, sender_domain='proveedor.invalid') == []
    assert 'external_account_action_reply_to_mismatch' in {
        signal.rule for signal in detect_content_signals(body, sender_domain='proveedor.invalid', reply_to_mismatch=True)
    }
    assert detect_content_signals(body, sender_domain='portal.invalid', reply_to_mismatch=True) == []


@pytest.mark.parametrize('body,should_adjust', [
    ('Nunca compartas tu clave Token. El aviso es informativo.', False),
    ('Inicio de sesión bloqueado. Si fuiste vos, no es necesario responder.', False),
    ('Nunca compartas tu clave Token. Ingresá tu contraseña en el portal.', True),
    ('No respondas este correo sobre la deuda. <a href="https://portal.invalid">Estado</a>.', True),
    (
        'No es necesario responder por la deuda. '
        '<a href="https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fportal.invalid">Estado</a>.',
        True,
    ),
])
def test_preventive_notice_only_skips_freemail_adjustment_for_safe_content(body, should_adjust):
    from schemas import EmailPayloadSchema
    from services.analyzer import _classify_payload

    payload = EmailPayloadSchema(
        metadata={'remitente_email': 'sender@gmail.com'},
        contenido=body,
        security_features={'spf_result': 'pass', 'dkim_result': 'pass'},
    )
    result = _classify_payload(payload)
    assert ('freemail_riesgo' in {adj.rule for adj in result['security_adjustments']}) == should_adjust


@pytest.mark.parametrize('body,rule,intent', [
    (CREDENTIAL_REQUESTS[0], 'credential_disclosure_request', 'solicitar_credenciales'),
    (PAYMENT_REQUESTS[0], 'payment_redirection_no_verification', 'desviar_pago'),
])
def test_http_response_exposes_rule_and_evidence_even_with_authenticated_headers(body, rule, intent):
    import main
    from services import analyzer
    from services.slm_explanation import render_server_fallback
    contexts = []

    def fallback(context):
        contexts.append(context)
        return render_server_fallback(context)

    with patch.object(analyzer, '_ANALYSIS_CACHE', {}), \
         patch('services.slm_client.generate_slm_explanation', side_effect=fallback):
        response = TestClient(main.app).post('/api/v1/analyze',
            headers={main.API_KEY_NAME: main.API_KEY}, json={
                'metadata': {'asunto': 'Solicitud', 'remitente_email': 'sender@example.invalid'},
                'contenido': body,
                'security_features': {'spf_result': 'pass', 'dkim_result': 'pass',
                                      'dmarc_result': 'pass', 'auth_as': 'Internal'},
            })
    assert response.status_code == 200
    data = response.json()
    assert data['is_phishing'] is True
    assert data['risk_score'] >= 0.95
    assert data['raw_model_score'] < analyzer.UMBRAL_CRITICO
    assert data['decision_source'] == 'content_security_rule'
    assert data['intent'] == intent
    assert data['content_signals'][0]['rule'] == rule
    assert data['content_signals'][0]['description'] in data['reason']
    assert contexts[0].evidence[0].evidence_id == 'content.' + rule
    assert data['content_signals'][0]['description'] in data['slm_explanation']
