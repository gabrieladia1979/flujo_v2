import re
import numpy as np
import spacy
from spacy.matcher import Matcher
from urllib.parse import urlparse
import hashlib
import pickle
import os
import json
from collections import OrderedDict
from html import unescape
from html.parser import HTMLParser

from schemas import EmailPayloadSchema, AnalysisResultSchema, SecurityFeaturesSchema
from services.classifier_contract import (
    DEFAULT_MODEL_PATH,
    LEGACY_XGBOOST_RUNTIME_VERSION,
    PRODUCTION_PHISHING_PROBABILITY_INDEX,
)

# 1. CARGA DE SPACY Y DEFINICIÓN DEL TOKENIZER (DEBE ESTAR ANTES DEL PICKLE LOAD)
nlp = None
try:
    nlp = spacy.load("es_core_news_sm")
    nlp.max_length = 50000
except OSError:
    pass

import __main__
def lematizador_spacy(texto):
    doc = nlp(texto.lower())
    return [token.lemma_ for token in doc if not token.is_punct and not token.is_space and not token.is_stop]
__main__.lematizador_spacy = lematizador_spacy

# 2. CARGA DEL PICKLE V4
modelo_exportado = None
tfidf = None
scaler_meta = None
scaler_slots = None
scaler_legibilidad = None
calibrated_model = None
LOADED_MODEL_PATH = None
UMBRAL_CRITICO = 0.91
DOMINIOS_OFICIALES = []


class ClassifierUnavailableError(RuntimeError):
    """Raised when normal model inference is requested without a loaded model."""


class ClassifierInputTooLongError(ValueError):
    """The whole message cannot be processed; never silently truncate it."""

def _load_model(model_path=None):
    global modelo_exportado, tfidf, scaler_meta, scaler_slots, scaler_legibilidad
    global calibrated_model, UMBRAL_CRITICO, DOMINIOS_OFICIALES
    global LOADED_MODEL_PATH

    from pathlib import Path
    selected_path = Path(model_path or os.getenv("PFI_CLASSIFIER_MODEL_PATH") or DEFAULT_MODEL_PATH)
    if not selected_path.is_absolute():
        selected_path = DEFAULT_MODEL_PATH.parents[1] / selected_path
    # A changed classifier must never reuse a verdict from the prior artifact.
    if "_ANALYSIS_CACHE" in globals():
        _ANALYSIS_CACHE.clear()
    try:
        import xgboost
        if xgboost.__version__ != LEGACY_XGBOOST_RUNTIME_VERSION:
            raise ClassifierUnavailableError(
                f"El pickle histórico requiere xgboost=={LEGACY_XGBOOST_RUNTIME_VERSION}; "
                f"se encontró {xgboost.__version__}. Instale requirements.txt."
            )
        with open(selected_path, 'rb') as f:
            modelo_exportado = pickle.load(f)
        
        tfidf = modelo_exportado['tfidf']
        scaler_meta = modelo_exportado['scaler_meta']
        scaler_slots = modelo_exportado['scaler_slots']
        scaler_legibilidad = modelo_exportado.get('scaler_legibilidad', None)
        calibrated_model = modelo_exportado['calibrated_model']
        UMBRAL_CRITICO = modelo_exportado['umbral_critico']
        DOMINIOS_OFICIALES = modelo_exportado.get('dominios_oficiales', [])
        LOADED_MODEL_PATH = selected_path.resolve()
        print("[Analyzer] Modelo XGBoost V4 cargado exitosamente.")
    except Exception as e:
        modelo_exportado = None
        tfidf = None
        scaler_meta = None
        scaler_slots = None
        scaler_legibilidad = None
        calibrated_model = None
        LOADED_MODEL_PATH = None
        print(f"[!] Error crítico cargando el modelo real: {e}")

_load_model()

# 3. REGLAS NLU (6 CATEGORÍAS)
def _crear_matcher():
    matcher = Matcher(nlp.vocab)
    matcher.add("URGENCIA", [
        [{"LOWER": {"IN": ["inmediatamente", "asap", "suspensión", "suspendida", "bloqueada", "bloqueado", "immediately", "urgent", "urgently", "suspended", "suspension", "blocked"]}}],
        [{"LOWER": "acción"}, {"LOWER": "requerida"}],
        [{"LOWER": "action"}, {"LOWER": "required"}],
        [{"LOWER": "último"}, {"LOWER": "aviso"}],
        [{"LOWER": "final"}, {"LOWER": "notice"}],
        [{"LOWER": "evitar"}, {"LOWER": "la"}, {"LOWER": "suspensión"}],
        [{"LOWER": "account"}, {"LOWER": "suspended"}],
    ])
    matcher.add("AUTORIDAD", [
        [{"LOWER": {"IN": ["afip", "arca", "anses", "bcra", "mastercard", "mercadopago", "netflix", "microsoft", "apple", "google", "paypal", "support"]}}],
        [{"LOWER": "red"}, {"LOWER": "link"}],
        [{"LOWER": "cajero"}, {"LOWER": "link"}],
        [{"LOWER": "banco"}, {"IS_TITLE": True}],
        [{"LOWER": "bank"}, {"IS_TITLE": True}],
        [{"LOWER": "agencia"}, {"LOWER": "de"}, {"LOWER": "recaudación"}],
        [{"LOWER": "help"}, {"LOWER": "desk"}],
    ])
    matcher.add("FINANCIERO", [
        [{"LOWER": {"IN": ["cbu", "alias", "deuda", "token", "cvv", "embargo", "invoice", "payment", "wire", "password", "credentials"]}}],
        [{"LOWER": "código"}, {"LOWER": "de"}, {"LOWER": "seguridad"}],
        [{"LOWER": "código"}, {"LOWER": "pin"}],
        [{"LOWER": "código"}, {"LOWER": "sms"}],
        [{"LOWER": "clave"}, {"LOWER": "fiscal"}],
        [{"LOWER": "actualizar"}, {"LOWER": "datos"}],
        [{"LOWER": "bank"}, {"LOWER": "account"}],
        [{"LOWER": "security"}, {"LOWER": "code"}],
        [{"LOWER": "authentication"}, {"LOWER": "code"}],
    ])
    matcher.add("AMENAZA", [
        [{"LOWER": "acciones"}, {"LOWER": "legales"}],
        [{"LOWER": "legal"}, {"LOWER": "action"}],
        [{"LOWER": "embargo"}, {"LOWER": "preventivo"}],
        [{"LOWER": "embargo"}, {"LOWER": "de"}, {"LOWER": {"IN": ["bienes", "cuentas"]}}],
        [{"LOWER": {"IN": ["infracción", "sanción", "sanciones", "penalidad", "penalty", "termination", "terminated"]}}],
        [{"LOWER": "será"}, {"LOWER": {"IN": ["bloqueada", "bloqueado", "suspendida", "suspendido", "embargada", "embargado"]}}],
        [{"LOWER": "will"}, {"LOWER": "be"}, {"LOWER": {"IN": ["suspended", "blocked", "terminated", "closed"]}}],
    ])
    matcher.add("CALL_TO_ACTION", [
        [{"LOWER": "haciendo"}, {"LOWER": "clic"}],
        [{"LOWER": "haga"}, {"LOWER": "clic"}],
        [{"LOWER": "ingrese"}, {"LOWER": {"IN": ["al", "a", "en"]}}],
        [{"LOWER": "acceda"}, {"LOWER": {"IN": ["al", "a"]}}],
        [{"LOWER": "verifique"}, {"LOWER": "su"}],
        [{"LOWER": "verificá"}, {"LOWER": "tu"}],
        [{"LOWER": "actualizá"}, {"LOWER": "tu"}],
        [{"LOWER": "complete"}, {"LOWER": "la"}, {"LOWER": "verificación"}],
        [{"LOWER": "click"}, {"LOWER": "here"}],
        [{"LOWER": "sign"}, {"LOWER": "in"}],
        [{"LOWER": "log"}, {"LOWER": "in"}],
        [{"LOWER": "verify"}, {"LOWER": "your"}],
        [{"LOWER": "approve"}, {"LOWER": "the"}],
    ])
    matcher.add("TEMPORAL", [
        [{"LIKE_NUM": True}, {"LOWER": {"IN": ["horas", "días", "minutos", "hours", "days", "minutes"]}}],
        [{"LOWER": "plazo"}, {"LOWER": {"IN": ["máximo", "de"]}}],
        [{"LOWER": "días"}, {"LOWER": "hábiles"}],
        [{"LOWER": "today"}],
    ])
    return matcher

matcher_global = _crear_matcher() if nlp is not None else None

# 4. FUNCIONES DE UTILIDAD (URL, TYPOSQUATTING, LEGIBILIDAD)
def extraer_urls(texto): 
    return re.findall(r'https?://[^\s<>"\'\)\]]+|www\.[^\s<>"\'\)\]]+', str(texto), re.IGNORECASE)

def extraer_dominio(url):
    try:
        value = url.strip()
        if value.startswith('//'):
            value = 'https:' + value
        elif not re.match(r'^https?://', value, re.IGNORECASE):
            value = 'http://' + value
        domain = (urlparse(value).hostname or '').lower().rstrip('.')
        return domain.removeprefix('www.')
    except ValueError:
        return ''


class _EmailHTMLParser(HTMLParser):
    """Retain navigable destinations which disappear when HTML is stripped."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.urls = []

    def handle_starttag(self, tag, attrs):
        attribute = {'a': 'href', 'area': 'href', 'form': 'action'}.get(tag)
        if attribute:
            for key, value in attrs:
                if key == attribute and value:
                    value = value.strip()
                    if value.startswith('//'):
                        value = 'https:' + value
                    if re.match(r'^(https?://|www\.)', value, re.IGNORECASE):
                        self.urls.append(value)


def extraer_urls_correo(raw, visible):
    parser = _EmailHTMLParser()
    parser.feed(raw)
    # An anchor showing its own URL is one destination, not two features.
    return list(dict.fromkeys(extraer_urls(visible) + parser.urls))

def dominio_es_oficial(dominio): 
    return bool(dominio) and any(dominio == o or dominio.endswith('.' + o) for o in DOMINIOS_OFICIALES)

def damerau_levenshtein(s1, s2):
    len_s1, len_s2 = len(s1), len(s2)
    d = [[0] * (len_s2 + 1) for _ in range(len_s1 + 1)]
    for i in range(len_s1 + 1): d[i][0] = i
    for j in range(len_s2 + 1): d[0][j] = j
    for i in range(1, len_s1 + 1):
        for j in range(1, len_s2 + 1):
            cost = 0 if s1[i-1] == s2[j-1] else 1
            d[i][j] = min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + cost)
            if i > 1 and j > 1 and s1[i-1] == s2[j-2] and s1[i-2] == s2[j-1]: d[i][j] = min(d[i][j], d[i-2][j-2] + cost)
    return d[len_s1][len_s2]

def indice_fernandez_huerta(texto):
    palabras = re.findall(r'\b[a-záéíóúüñ]+\b', str(texto).lower())
    if len(palabras) < 5: return 50.0
    silabas = sum(max(sum(1 for char in p if char in "aeiouáéíóúü" and (p.index(char)==0 or p[p.index(char)-1] not in "aeiouáéíóúü")), 1) for p in palabras)
    frases = max(len([f for f in re.split(r'[.!?]+', str(texto)) if f.strip()]), 1)
    return round(206.84 - (0.60 * (silabas/len(palabras)*100)) - (1.02 * (frases/len(palabras)*100)), 2)

def _apply_security_adjustments(risk_score, is_phishing, security_features):
    from services.security_rules import apply_security_rules
    adjustments = apply_security_rules(security_features)
    total_delta = sum(adj.delta for adj in adjustments)
    # Limitar el delta acumulado para evitar que múltiples señales leves
    # empujen un correo legítimo por encima del umbral de phishing.
    total_delta = max(min(total_delta, 0.35), -0.35)
    adjusted_score = min(max(risk_score + total_delta, 0.0), 1.0)
    adjusted_is_phishing = adjusted_score >= UMBRAL_CRITICO
    return adjusted_score, adjusted_is_phishing, adjustments

_ANALYSIS_CACHE = OrderedDict()
_CACHE_MAX_SIZE = 1000

def _get_cached_analysis(key: str):
    if key in _ANALYSIS_CACHE:
        if hasattr(_ANALYSIS_CACHE, "move_to_end"):
            _ANALYSIS_CACHE.move_to_end(key)
        return _ANALYSIS_CACHE[key]
    return None

def _set_cached_analysis(key: str, value):
    _ANALYSIS_CACHE[key] = value
    if hasattr(_ANALYSIS_CACHE, "move_to_end"):
        _ANALYSIS_CACHE.move_to_end(key)
    if len(_ANALYSIS_CACHE) > _CACHE_MAX_SIZE:
        if hasattr(_ANALYSIS_CACHE, "popitem"):
            try:
                _ANALYSIS_CACHE.popitem(last=False)
                return
            except TypeError:
                pass
        try:
            _ANALYSIS_CACHE.pop(next(iter(_ANALYSIS_CACHE)))
        except Exception:
            pass

def extract_model_inputs(payload: EmailPayloadSchema) -> dict:
    """Shared raw features for training and serving; no fitted transforms or labels."""
    asunto = payload.metadata.asunto or ""

    contenido_raw = payload.contenido or ""
    contenido = unescape(re.sub(r'<[^>]+>', ' ', contenido_raw))
    contenido = re.sub(r'\s+', ' ', contenido).strip()

    attachments_count = payload.security_features.attachment_count if payload.security_features else 0
    hops_count = payload.security_features.received_hop_count if payload.security_features else 3

    if nlp is None or matcher_global is None:
        raise ClassifierUnavailableError("El procesador de texto no se encuentra cargado.")

    if len(f"{asunto} {contenido}") > nlp.max_length:
        raise ClassifierInputTooLongError(
            f"El correo supera el límite de {nlp.max_length} caracteres de texto del clasificador."
        )

    urls = extraer_urls_correo(contenido_raw, contenido)
    url_count = len(urls)

    doc = nlp(f"{asunto} {contenido}")
    slots_count = {"URGENCIA": 0, "AUTORIDAD": 0, "FINANCIERO": 0, "AMENAZA": 0, "CALL_TO_ACTION": 0, "TEMPORAL": 0}
    slots_text = {"URGENCIA": [], "AUTORIDAD": [], "FINANCIERO": [], "AMENAZA": [], "CALL_TO_ACTION": [], "TEMPORAL": []}

    for match_id, start, end in matcher_global(doc):
        cat = nlp.vocab.strings[match_id]
        slots_count[cat] += 1
        slots_text[cat].append(doc[start:end].text)

    tiene_url = 1 if urls else 0
    url_usa_http = 0; url_oficial_val = 0; url_suplantada_val = 0; url_tiene_ip_val = 0; typosquatting_val = 0
    entidades_suplantables = ["afip", "arca", "bcra", "anses", "mercadopago", "galicia", "santander", "macro", "nacion", "redlink", "netflix", "correo", "pami"]

    for u in urls:
        if u.lower().startswith('http://'): url_usa_http = 1
        dom = extraer_dominio(u)
        if dominio_es_oficial(dom): url_oficial_val = 1
        for ent in entidades_suplantables:
            if ent in dom and not dominio_es_oficial(dom): url_suplantada_val = 1; break
        if re.match(r'\d+\.\d+\.\d+\.\d+', dom or ''): url_tiene_ip_val = 1
        if not dominio_es_oficial(dom) and any(1 <= damerau_levenshtein(dom, o) <= 2 for o in DOMINIOS_OFICIALES): typosquatting_val = 1

    ifh = indice_fernandez_huerta(f"{asunto} {contenido}")

    return {
        "text": f"{asunto} {contenido}",
        "metadata": [url_count, attachments_count, hops_count],
        "slots": [slots_count['URGENCIA'], slots_count['AUTORIDAD'], slots_count['FINANCIERO'], slots_count['AMENAZA'], slots_count['CALL_TO_ACTION'], slots_count['TEMPORAL'], url_count],
        "urls": [tiene_url, tiene_url, url_usa_http, url_usa_http, url_oficial_val, url_oficial_val, url_suplantada_val, url_suplantada_val, url_tiene_ip_val, url_tiene_ip_val, typosquatting_val],
        "readability": [ifh],
        "slots_count": slots_count,
        "slots_text": slots_text,
        "detected_urls": urls,
    }


def _classify_payload(payload: EmailPayloadSchema) -> dict:
    """Run the authoritative classifier and expose internal evaluation diagnostics."""
    from services.security_rules import check_critical_threats
    from services.bank_identity import analyze_bank_identity, bank_for_domain
    from services.content_rules import detect_content_signals, is_preventive_notice
    from services.link_rules import host_matches, inspect_message_links

    bank_context, bank_signals = analyze_bank_identity(
        payload, extraer_urls_correo(payload.contenido or "", payload.contenido or "")
    )

    if payload.security_features:
        es_critico, razon_critica = check_critical_threats(payload.security_features)
        if es_critico:
            return {
                "raw_score": None,
                "risk_score": 1.0,
                "is_phishing": True,
                "intent": "suplantacion_o_malware",
                "slots_detectados": {},
                "security_adjustments": [],
                "decision_source": "critical_security_rule",
                "critical_reason": razon_critica,
                "bank_context": bank_context,
            }

    if calibrated_model is None or tfidf is None:
        raise ClassifierUnavailableError("El modelo de IA no se encuentra cargado.")
    inputs = extract_model_inputs(payload)
    asunto = payload.metadata.asunto or ""
    contenido_raw = payload.contenido or ""
    slots_count = inputs["slots_count"]
    slots_text = inputs["slots_text"]
    urls = inputs["detected_urls"]
    vec_text = tfidf.transform([inputs["text"]]).toarray()
    vec_meta = scaler_meta.transform([inputs["metadata"]])
    vec_slots = scaler_slots.transform([inputs["slots"]])
    vec_url = np.asarray([inputs["urls"]])
    vec_legibilidad = (scaler_legibilidad.transform([inputs["readability"]])
                       if scaler_legibilidad is not None else np.asarray([inputs["readability"]]))
    X_input = np.hstack([vec_text, vec_meta, vec_slots, vec_url, vec_legibilidad])

    security_features = payload.security_features.model_copy() if payload.security_features else None
    if bank_context.sender_domain:
        sender_dom = bank_context.sender_domain
        if security_features:
            if bank_context.sender_bank:
                # Use the maintained bank registry, not a raw From split or
                # model-era URL whitelist. A bank name alone grants no trust.
                security_features.is_trusted_domain = (
                    bank_context.sender_status == "known_domain_authenticated"
                )
                if not security_features.has_headers:
                    # Contradictory pass flags without header evidence must not
                    # create authentication discounts. Preserve negative signals.
                    for attribute in ("spf_result", "dkim_result", "dmarc_result", "compauth_result"):
                        if getattr(security_features, attribute).lower() == "pass":
                            setattr(security_features, attribute, "unknown")
                    if security_features.auth_as == "Internal":
                        security_features.auth_as = "unknown"
            else:
                security_features.is_trusted_domain = dominio_es_oficial(sender_dom)

    raw_score = float(
        calibrated_model.predict_proba(X_input)[0][PRODUCTION_PHISHING_PROBABILITY_INDEX]
    )
    risk_score = raw_score
    is_phishing = raw_score >= UMBRAL_CRITICO
    sender_domain = bank_context.sender_domain

    def is_known_host(host):
        return dominio_es_oficial(host) or bank_for_domain(host) is not None or host_matches(host, 'gob.ar')

    link_evidence = inspect_message_links(contenido_raw)
    content_signals = detect_content_signals(
        contenido_raw,
        asunto,
        sender_name=payload.metadata.remitente_nombre or '',
        sender_domain=sender_domain,
        reply_to_mismatch=bool(security_features and not security_features.from_reply_to_match),
        is_known_host=is_known_host,
        link_evidence=link_evidence,
    ) + bank_signals

    security_adjustments = None
    decision_source = "model_only"
    if security_features is not None:
        risk_score, is_phishing, security_adjustments = _apply_security_adjustments(
            risk_score, is_phishing, security_features
        )
        decision_source = "model_and_security_rules"
        
        freemails = {"gmail.com", "hotmail.com", "yahoo.com", "outlook.com", "live.com"}
        if sender_domain in freemails and (slots_count['FINANCIERO'] > 0 or slots_count['URGENCIA'] > 0):
            only_known_links = all(
                host_matches(host, sender_domain) or is_known_host(host)
                for _, hosts in link_evidence[1] for host in hosts
            )
            if content_signals or not only_known_links or not is_preventive_notice(contenido_raw, asunto):
                from schemas import SecurityAdjustment
                security_adjustments.append(SecurityAdjustment(
                    rule="freemail_riesgo",
                    delta=0.25,
                    description="Remitente de correo gratuito con lenguaje financiero o de urgencia"
                ))
                risk_score = min(risk_score + 0.25, 1.0)
                is_phishing = risk_score >= UMBRAL_CRITICO

    if content_signals:
        # Policy floor, not an additional calibrated model probability. Apply
        # after header discounts: authenticated senders can still request secrets.
        risk_score = max(risk_score, UMBRAL_CRITICO, 0.95)
        is_phishing = True
        decision_source = "content_security_rule"

    if not is_phishing:
        intent = "comunicacion_operativa"
    elif any(s.rule in (
        'credential_disclosure_request', 'mfa_push_coercion', 'device_code_coercion',
        'qr_phishing', 'external_account_action_reply_to_mismatch',
    ) for s in content_signals):
        intent = "solicitar_credenciales"
    elif any(s.rule in ('payment_redirection_no_verification', 'gift_card_code_request') for s in content_signals):
        intent = "desviar_pago"
    elif any(s.rule == 'unverified_app_consent_coercion' for s in content_signals):
        intent = "suplantacion_o_malware"
    elif any(s.rule == 'bank_brand_impersonation' for s in content_signals):
        intent = "suplantacion_bancaria"
    elif any(s.rule == 'delivery_fee_fraud' for s in content_signals) or slots_count['FINANCIERO'] > 0:
        intent = "coaccionar_pago"
    else:
        intent = "intencion_no_determinada"

    return {
        "raw_score": raw_score,
        "risk_score": risk_score,
        "is_phishing": is_phishing,
        "intent": intent,
        "slots_detectados": slots_text,
        "security_adjustments": security_adjustments,
        "decision_source": decision_source,
        "critical_reason": None,
        "feature_count": int(X_input.shape[1]),
        "urls_detectadas": urls,
        "content_signals": content_signals,
        "bank_context": bank_context,
        "X_input": X_input,
    }


def _structured_explanation(context, *, use_slm: bool) -> tuple[str, str]:
    """Return a validated JSON explanation and disclose whether the SLM supplied it."""
    from services.slm_explanation import build_safe_fallback, validate_or_fallback_slm_output

    if not use_slm:
        return build_safe_fallback(context).model_dump_json(), "fallback"

    try:
        from services.slm_client import generate_slm_explanation
        raw_output = generate_slm_explanation(context)
    except Exception:
        raw_output = None
    if raw_output is None:
        return build_safe_fallback(context).model_dump_json(), "fallback"
    result = validate_or_fallback_slm_output(raw_output, context)
    return result.explanation.model_dump_json(), "fallback" if result.used_fallback else "slm"


def analyze_email(payload: EmailPayloadSchema, *, quick: bool = False) -> AnalysisResultSchema:
    from services.slm_explanation import (
        build_analyzer_evidence,
        build_explanation_context,
        MAX_EVIDENCE_ITEMS,
    )

    content_hash = hashlib.sha256(
        json.dumps({"payload": payload.model_dump(mode="json"), "quick": quick}, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    cached = _get_cached_analysis(content_hash)
    if cached is not None:
        return cached

    # An unavailable classifier is an analysis error, never a legitimate verdict.
    diagnostics = _classify_payload(payload)

    if diagnostics["decision_source"] == "critical_security_rule":
            razon_critica = diagnostics["critical_reason"]
            critical_intent = "suplantacion_o_malware"
            critical_evidence = build_analyzer_evidence(
                {}, [], is_phishing=True, critical_reason=razon_critica
            )
            critical_context = build_explanation_context(
                is_phishing=True,
                risk_score=1.0,
                intent=critical_intent,
                evidence=critical_evidence,
            )
            express_explanation, explanation_source = _structured_explanation(
                critical_context, use_slm=not quick
            )

            resultado_express = AnalysisResultSchema(
                is_phishing=True,
                risk_score=1.0,
                reason="🛑 PHISHING COMPROBADO POR METADATOS",
                intent=critical_intent,
                slots_detectados={},
                security_adjustments=[],
                slm_explanation=express_explanation,
                explanation_source=explanation_source,
                decision_source="critical_security_rule",
                bank_context=diagnostics.get("bank_context"),
            )
            _set_cached_analysis(content_hash, resultado_express)
            return resultado_express

    risk_score = diagnostics["risk_score"]
    is_phishing = diagnostics["is_phishing"]
    intent = diagnostics["intent"]
    slots_text = diagnostics["slots_detectados"]
    security_adjustments = diagnostics["security_adjustments"]

    # 9. Veredicto
    reason = "🔴 PHISHING DETECTADO" if is_phishing else "🟢 LEGÍTIMO"
    content_signals = diagnostics.get("content_signals", [])
    if content_signals:
        reason += ": " + " ".join(signal.description for signal in content_signals)

    # 10. Explicación Segura usando SLM Local (Fallback automático en caso de error)
    # Se integra el componente del servidor dedicado a generar explicaciones,
    # desacoplando la generación del veredicto.
    explanation_evidence = build_analyzer_evidence(
        slots_text,
        security_adjustments,
        is_phishing=is_phishing,
        content_signals=content_signals,
    )
    bank_context = diagnostics.get("bank_context")
    if bank_context and bank_context.observations:
        from services.slm_explanation import ExplanationEvidence, EvidenceSource
        explanation_evidence = [ExplanationEvidence(
            evidence_id=f"bank.identity_{index}", text=observation,
            source=EvidenceSource.OBSERVED_SIGNAL,
        ) for index, observation in enumerate(bank_context.observations)] + explanation_evidence
    
    if is_phishing and not quick:
        try:
            from services.explainer import extract_shap_insights
            X_input_mat = diagnostics.get("X_input")
            if X_input_mat is not None and calibrated_model is not None and tfidf is not None:
                shap_words = extract_shap_insights(calibrated_model, X_input_mat, tfidf)
                if shap_words:
                    from services.slm_explanation import ExplanationEvidence, EvidenceSource
                    vocabulary = set(tfidf.get_feature_names_out())
                    valid_words = [w for w in shap_words if w in vocabulary]
                    if valid_words:
                        explanation_evidence.append(ExplanationEvidence(
                            evidence_id="evidence.keywords",
                            text=f"Palabras clave detectadas: {', '.join(valid_words[:5])}",
                            source=EvidenceSource.CLASSIFIER,
                        ))
        except Exception:
            pass
    explanation_context = build_explanation_context(
        is_phishing=is_phishing,
        risk_score=round(float(risk_score), 4),
        intent=intent,
        evidence=explanation_evidence[:MAX_EVIDENCE_ITEMS],
    )
    
    # Legitimate mail takes the fast path. Phishing mail may use the SLM, but
    # only a validated response is exposed as model-generated content.
    slm_explanation, explanation_source = _structured_explanation(
        explanation_context, use_slm=is_phishing and not quick
    )

    final_result = AnalysisResultSchema(
        is_phishing=is_phishing,
        risk_score=round(float(risk_score), 4),
        reason=reason,
        intent=intent,
        slots_detectados=slots_text,
        security_adjustments=security_adjustments,
        slm_explanation=slm_explanation,
        explanation_source=explanation_source,
        raw_model_score=diagnostics.get("raw_score"),
        decision_source=diagnostics["decision_source"],
        content_signals=content_signals,
        bank_context=bank_context,
    )
    _set_cached_analysis(content_hash, final_result)
    return final_result
