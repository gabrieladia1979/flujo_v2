"""Conservative bilingual content rules complementing the unchanged ML model.

These are observable combinations, not calibrated probabilities or proof of
fraud. Quoted examples and negated requests are excluded locally, never by
allowlisting an entire message because it mentions training or security.
"""

import json
from pathlib import Path
import re
import unicodedata
from html.parser import HTMLParser

from schemas import ContentSignal


class _VisibleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.ignored = []

    def handle_starttag(self, tag, attrs):
        if tag in {'blockquote', 'script', 'style'}:
            self.ignored.append(tag)
        elif not self.ignored and tag in {'p', 'div', 'br', 'li'}:
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if self.ignored and tag == self.ignored[-1]:
            self.ignored.pop()
        elif not self.ignored and tag in {'p', 'div', 'li'}:
            self.parts.append('\n')

    def handle_data(self, data):
        if not self.ignored:
            self.parts.append(data)


def _clauses(text):
    parser = _VisibleText()
    parser.feed(text)
    visible = ''.join(parser.parts)
    visible = re.sub(r'(?m)^\s*>[^\n]*', '', visible)
    visible = re.sub(r'(?i)\b(?:ejemplo|frase|dice|decia|decía|dicen|mensaje sospechoso|example|quote)\s*(?::\s*)?(?:"[^"\n]*"|“[^”\n]*”|«[^»\n]*»)', '', visible)
    visible = re.sub(r'(?i)\b(?:https?://)?(?:www\.)?microsoft(?:\.|\[\.\])com/devicelogin\b',
                     ' microsoft.com/devicelogin ', visible)
    visible = re.sub(r'(?i)\b(?:https?://|www\.)[^\s<>"\']+', ' sitio ', visible)
    normalized = ''.join(c for c in unicodedata.normalize('NFKD', visible.lower())
                         if not unicodedata.combining(c))
    normalized = re.sub(r"\bdon['’]t\b", 'do not', normalized)
    return [
        re.sub(r'\s+', ' ', s).strip()
        for s in re.split(r'(?<!\w)\.|\.(?!\w)|[!?;\n]+|\b(?:pero|sin embargo|but|however)\b', normalized)
        if s.strip()
    ]


_SEND = re.compile(
    r'\b(?:responda|responde|respondeme|respondanos|envie|envia|enviame|envieme|envienos|envienme|mande|manda|mandame|mandeme|'
    r'comparta|comparti|compartime|facilite|facilita|ingrese|ingresa|ingresando|actualice|actualiza|actualizando|'
    r'confirme|confirma|confirmar|escriba|escribe|escriban|envianos|mandes|mandarnos|'
    r'ingresar|valida|valide|validar|renueva|renueve|renova|renovar|revalida|revalide|revalidar|'
    r'completa|complete|completar|carga|cargue|cargar|informa|informe|restablece|restablezca|'
    r'reply|replying|send|sending|provide|providing|share|sharing|enter|entering|input|inputting|submit|submitting|verify|verifying|confirm|confirming|updating)\b'
)

_SECRET = re.compile(
    r'\b(?:contrasenas?|passwords?|claves? (?:fiscal(?:es)?|bancarias?|de (?:acceso|home banking)|token)|'
    r'usuario y clave|(?:credenciales|datos) de acceso|tokens?|cvv|pin|'
    r'codigos? (?:sms|mfa|2fa|token|de (?:seguridad|verificacion|autenticacion|un solo uso))|'
    r'credentials?|(?:one[ -]time (?:authentication )?codes?|mfa codes?|2fa codes?)|authentication codes?|verification codes?|security codes?|recovery codes?|(?:six|6)[ -]digit|otp)\b'
)

_PAY = re.compile(
    r'\b(?:transfiera|transfieras|transferi|transfieran|transferir|transferilo|pague|paga|paguen|deposite|deposita|realice (?:el pago|la transferencia)|'
    r'(?:usa|use|utiliza|utilice)\b.{0,40}\b(?:cbu|alias|cuenta)|transfer|wire|pay|deposit|remit|make (?:the )?payment)\b'
)

_NEW_ACCOUNT = re.compile(
    r'\b(?:(?:nueva|otra) cuenta|cuenta (?:nueva|actualizada)|nuevo (?:cbu|alias)|(?:cbu|alias) (?:nuevo|actualizado)|'
    r'(?:new|updated|different)(?: [a-z]+)? (?:bank account|account)|(?:bank account|account) (?:new|updated))\b'
)
_PAYMENT_DESTINATION = re.compile(r'\b(?:cbu|alias|cuenta|bank account)\b')
_DESTINATION_CHANGE = re.compile(r'\b(?:confirmar|verificar|verify|confirm)\b.{0,35}\b(?:cambio|change)\b')

_NO_VERIFY = re.compile(
    r'\b(?:no (?:llame|llames|llamen|contacte|contactes|contacten|verifique|verifiques|consulte|consultes|siga)|'
    r'no (?:hace falta|es necesario) (?:llamar|contactar|confirmar|verificar)|ni (?:llamar|contactar|confirmar|verificar)|'
    r'sin (?:llamar|contactar|verificar|consultar|seguir)|'
    r'(?:do not|dont|never) (?:call|contact|verify|check|reach out|follow)|without (?:calling|contacting|verifying|following))\b'
)

_VERIFY_TARGET = re.compile(
    r'\b(?:proveedor|banco|titular|beneficiario|contacto|contactos|telefono|telefonicamente|interna|procedimiento|'
    r'supplier|vendor|bank|beneficiary|payee|phone|telephone|help desk|support|contact|verify|internal|procedure|records)\b'
)

_INDIRECT_REQUEST = re.compile(
    r'\b(?:sin|no|nunca|jamas|evite|consejos|recordatorio de seguridad|ejemplo|politica|'
    r'without|never|avoid|tips|advice|security reminder|example|policy|guidelines)\b'
)
_EDUCATIONAL_CONTEXT = re.compile(
    r'\b(?:consejos|recordatorio de seguridad|ejemplo|politica|tips|advice|security reminder|example|policy|guidelines)\b'
)
_NEGATED_ACTION = re.compile(
    r'\b(?:no|nunca|jamas|evite|evita|never|do not|dont|avoid)'
    r'(?: +(?:le|les|lo|la|las|los|me|te|nos|se|deb[ea]s?|deben|deberia|puedes?|'
    r'necesit(?:a|as|amos|an)|es necesario|hace falta|de|que|ever|you|should|need to))*\W*$|'
    r'\b(?:sin|without|ni|nor)(?: +(?:tener que|necesidad de|having to))?\W*$'
)
_EXCLUDED_SECRET = re.compile(
    r'\b(?:sin|without|no|not)\s+(?:debes\s+|debe\s+)?'
    r'(?:incluir|incluyas?|incluya|compartir|compartas?|comparta|mencionar|mostrar|muestres?|include|including|share|sharing|show|showing)'
    r'(?:\s+(?:do|tu|tus|su|sus|el|la|los|las|your|the|any|ningun|ninguna))*\s*$'
)
_NON_SECRET_OBJECT = re.compile(
    r'^\s*(?:(?:si|if)\s+(?:olvidaste|olvido|you forgot)|'
    r'(?:(?:el|la|las|los|the)\s+)?(?:instrucciones|informacion|enlaces?|instructions|information|links?)\s+'
    r'(?:para (?:restablecer|recuperar|cambiar)|sobre|acerca de|to (?:reset|recover|change)|about))\b'
)
_KEEP_SECRET_BY_SIGNING_IN = re.compile(
    r'\b(?:manten|mantene|mantenga|conserva|conserve|keep)\b.{0,55}\b(?:contrasena|password)s?\s+'
    r'(?:(?:actual|vigente|anterior)\s+)?'
    r'(?:ingresando|completando|escribiendo|validando|by (?:entering|inputting|providing))\b'
)

_PRIOR_VERIFICATION = re.compile(
    r'\b(?:despues de|tras|previa|solo si|una vez|before|prior to|after|only if|once)\b.{0,70}'
    r'\b(?:verificar|verificacion|confirmar|confirmado|validar|validado|verify|verification|confirm|confirmed|validate|calling)\b'
)

# Amenazas 2026: MFA Push fatigue & Coerción de Notificaciones
_MFA_APPROVE = re.compile(
    r'\b(?:approve|aprobar|apruebe|apruebes|aprueba|aproba|acepta|acepte|aceptar|autorice|autoriza|autorizar)\b'
)
_MFA_CONTEXT = re.compile(r'\b(?:sign-in|login|inicio de sesion|iniciado sesion|autenticacion|authenticator|mfa|push|acceso|dispositivo|telefono|phone)\b')
_MFA_NOTIFICATION = re.compile(r'\b(?:notifications?|prompts?|requests?|notificaciones?|solicitudes?|aviso)\b')
_MFA_COERCE = re.compile(r'\b(?:even if you did not|even if you have not|aunque no|sin (?:haber|que hayas)|do not contact|no contacte|no llame|dont contact|do not reject|no la rechace|quedara suspendida|will be suspended|on your behalf|en su nombre)\b')

# Amenazas 2026: Consent Phishing / Abuso de Permisos de Aplicaciones no verificadas
_APP_PERM = re.compile(
    r'\b(?:acepta|acepte|aceptar|concede|conceder|autoriza|autorizar|approve|grant|authorize|accept)\b.{0,40}'
    r'\b(?:permisos|acceso|access|permissions)\b'
)
_UNVERIFIED_APP = re.compile(
    r'\b(?:ignora|ignore|ignorar|bypassear)\b.{0,60}'
    r'\b(?:no verificad[oa]|unverified|advertencia|warning)\b|'
    r'\b(?:aunque|incluso si|even if)\b.{0,45}\b(?:no verificad[oa]|unverified)\b'
)

# Amenazas 2026: Device Code Login Coercion (microsoft.com/devicelogin abuse)
_DEVICE_CODE = re.compile(
    r'\b(?:devicelogin|codigo de dispositivo|device code)\b'
)
_DEVICE_PORTAL = re.compile(r'\bmicrosoft(?:\.|\[\.\])com/devicelogin\b')
_DEVICE_INLINE_CODE = re.compile(
    r'\b(?:codigo(?: de (?:dispositivo|acceso|vinculacion|prueba))?|device code)\s*'
    r'(?:[,:\-]\s*|\s+es\s*:?\s*)(?=[a-z0-9-]*[0-9-])[a-z0-9-]{6,24}(?![\w-])'
)
_DEVICE_APPROVE = re.compile(r'\b(?:autorice|autoriza|autorizar|apruebe|aproba|authorize|approve)\b')
_UNEXPECTED_DEVICE = re.compile(
    r'\b(?:ajen[oa]|desconocid[oa]|unknown|no (?:sea|es) (?:suyo|tuyo)|'
    r'no (?:lo )?(?:pediste|solicitaste|reconoces)|did not (?:request|recognize)|did not (?:belong|start))\b'
)

# Amenazas 2026: Fraude de tarifas de entrega / paquetería
_DELIVERY_CONTEXT = re.compile(
    r'\b(?:delivery|paquete|envio|shipping|package|parcel|postal|fedx|ups|dhl|correo|andreani)\b'
)
_DELIVERY_FEE = re.compile(
    r'\b(?:redelivery fee|delivery fee|customs fee|fee|tarifa|tasa|costo de (?:re)?envio)\b'
)
_DELIVERY_ACTION = re.compile(
    r'\b(?:pay|pague|paga|pagar|abonar|abone|abona)\b'
)



_GIFT_BUY = re.compile(r'\b(?:compra|compre|compren|comprar(?:las|los)?|buy|purchase)\b')
_GIFT = re.compile(r'\b(?:tarjetas? de regalo|gift cards?|giftcards?)\b')
_GIFT_CODES = re.compile(r'\b(?:envia|envie|enviame|manda|mande|mandame|mandes|responda|responde|responder|send|email|share|reply)\b.{0,100}\b(?:codigos?|redemption codes?|codes?)\b')
_GIFT_SECRECY = re.compile(r'\b(?:secreto|en reserva|reservad[oa]|confidencial|entre nosotros|no lo consultes|no consultes|sin consultar|no (?:me )?llames|no puedo atender|cannot take calls|keep this between us|confidential|secret|do not (?:call|consult|tell)|dont (?:call|tell))\b')

_MFA_ACCEPT = re.compile(r'\b(?:approve|apruebe|aprueba|aproba|acepte|acepta|autorice|autoriza)\b')
_MFA_THREAT = re.compile(r'\b(?:suspendida|bloqueada|desactivar[ae]?|cancelar[ae]?|perdida de acceso|quedara? (?:sin acceso|suspendid[ao]))\b')
_QR_SCAN = re.compile(r'\b(?:escanee|escanea|escanear|scan|abra (?:la camara|su camara))\b')
_QR_CONTEXT = re.compile(r'\b(?:qr|codigo qr|qr code)\b')
_QR_ACTION = re.compile(r'\b(?:ingrese|ingresa|acceda|valide|validar|configure|reconfigure|vincule|vincular|registre|revalide|revalidar|renueve|renovar)\b')
_QR_THREAT = re.compile(r'\b(?:expir[aoe]|caduc[oa]|caduque|venci[oa]|venza|vencimiento|suspendid[ao]|bloqueada?|desactivad[ao]|perder[ae]? acceso)\b')
_VERIFY_CHANGE = re.compile(r'\b(?:confirm|confirmar|confirmacion|verificar|verify|verificacion)\b')

def _affirmative_match(pattern, clause):
    for match in pattern.finditer(clause):
        prior = clause[:match.start()]
        prefix = re.split(r'[,:\u2014]', prior)[-1]
        # Limit negation/context to this request; a later sentence remains inspected.
        if _NEGATED_ACTION.search(prefix):
            continue
        if re.search(r'\b(?:ejemplo|frase|dice|decia|dicen|solicitud|mensaje sospechoso|example|quote|warning)\s*:\s*$', prior):
            continue
        yield match


_DOCUMENT_CONTEXT = re.compile(r'\b(?:documentos?|firma|firmar|documents?|signing|signature)\b')
_PROVIDED_DOCUMENT_CODE = re.compile(
    r'^(?:ingrese|ingresa|enter|input)\s+(?:(?:el|este|the|this)\s+)?'
    r'(?:codigo de (?:seguridad|acceso)|(?:security|access) code)\s*:\s*'
    r'([a-z0-9-]{8,64})(?![\w-])'
)


def _uses_supplied_document_code(clause, request):
    """Entering an explicit document code is not disclosing a personal secret.

    Match only this input request; never exempt a service name or entire email.
    Requests to send codes, enter a personal OTP or enter additional secrets
    remain subject to the normal disclosure rule.
    """
    tail = clause[request.start():]
    provided = _PROVIDED_DOCUMENT_CODE.match(tail)
    if not provided or not _DOCUMENT_CONTEXT.search(clause[max(0, request.start() - 180):request.end() + 140]):
        return False
    code = provided.group(1)
    if not (re.search(r'[a-z]', code) and re.search(r'\d', code)):
        return False
    return not _SECRET.search(tail[provided.end():provided.end() + 140])


_PREVENTIVE_NOTICE = re.compile(
    r'\b(?:nunca|jamas|no)\s+(?:compartas?|comparta|envies?|envie|entregues?|entregue|respondas?|responda)\b|'
    r'\b(?:no (?:es necesario|hace falta|necesitas|tenes que|requiere|se requiere|hay que)|'
    r'never (?:share|send|reply)|no (?:action|response|reply) (?:is )?required)\b'
)
_PUBLIC_AGENCIES = json.loads(
    (Path(__file__).resolve().parents[1] / 'data' / 'argentine_public_agencies.json').read_text(encoding='utf-8')
)['agencies']
_AGENCY_CLAIM = re.compile(
    r'\b(?:deuda|intimacion|embargo|saldo (?:pendiente|impago)|clave (?:fiscal|de la seguridad social)|'
    r'(?:bloque[oa]|suspendid[ao])\w* .{0,30}(?:cuenta|acceso))\b'
)
_AGENCY_ACTION = re.compile(
    r'\b(?:consulta|consulte|consultar|revisa|revise|revisar|regulariza|regularice|regularizar|'
    r'actualiza|actualice|actualizar|ingresa|ingrese|ingresar|confirma|confirme|confirmar|'
    r'valida|valide|validar|accede|acceda|restablece|restablezca|renueva|renueve|paga|pague|abone)\b'
)
_HIGH_RISK_LINK_ACTION = re.compile(
    r'\b(?:valida|valide|validar|verifica|verifique|verificar|confirma|confirme|confirmar|'
    r'actualiza|actualice|actualizar|ingresa|ingrese|ingresar|completa|complete|completar|'
    r'restablece|restablezca|restablecer|reactiva|reactive|reactivar|verify|validate|update|enter)\b'
    r'.{0,60}\b(?:cuenta|credenciales|acceso|identidad|clave|contrasena|datos bancarios|account|password|credentials)\b'
)


def is_preventive_notice(body, subject=''):
    """Recognize warnings or informational notices without a sensitive instruction."""
    clauses = _clauses(f'{subject}\n{body}')
    actions = (_SEND, _PAY, _MFA_APPROVE, _APP_PERM, _QR_SCAN, _GIFT_BUY, _HIGH_RISK_LINK_ACTION)
    return any(_PREVENTIVE_NOTICE.search(clause) for clause in clauses) and not any(
        any(_affirmative_match(action, clause)) for clause in clauses for action in actions
    )


def _public_agency_signals(clauses, link_blocks, sender_name, sender_domain):
    text = ' '.join(_clauses(sender_name) + clauses)
    if not _AGENCY_CLAIM.search(text):
        return
    for agency in _PUBLIC_AGENCIES:
        mentioned = any(re.search(r'(?<!\w)' + re.escape(alias) + r'(?!\w)', text) for alias in agency['aliases'])
        sender_uses_domain = any(sender_domain == domain or sender_domain.endswith('.' + domain) for domain in agency['domains'])
        if not (mentioned or sender_uses_domain):
            continue
        if any(
            any(host != 'gob.ar' and not host.endswith('.gob.ar') for host in hosts)
            and any(
                any(_affirmative_match(_AGENCY_ACTION, clause)) for clause in _clauses(block)
            )
            for block, hosts in link_blocks
        ):
            yield ContentSignal(
                rule='argentine_public_agency_external_link',
                description=f'El mensaje invoca a {agency["name"]} en relación con una deuda, intimación o clave y pide actuar mediante un enlace ajeno a los dominios oficiales del Estado argentino.',
            )
            return


def detect_content_signals(
    body: str, subject: str = '', *, sender_name: str = '', sender_domain: str = '',
    reply_to_mismatch: bool = False, is_known_host=None, link_evidence=None,
) -> list[ContentSignal]:
    clauses = _clauses(f'{subject}\n{body}' if subject else body)
    signals = []

    # 1. Petición directa de credenciales / contraseñas / códigos (Español e Inglés)
    for clause in clauses:
        requested = any(_affirmative_match(_KEEP_SECRET_BY_SIGNING_IN, clause))
        for request in _affirmative_match(_SEND, clause):
            if _uses_supplied_document_code(clause, request):
                continue
            prefix = re.split(r'[,—]', clause[:request.start()])[-1]
            target = clause[request.end():request.end() + 140]
            if _EDUCATIONAL_CONTEXT.search(prefix) or _NON_SECRET_OBJECT.match(target):
                continue
            if any(
                not _EXCLUDED_SECRET.search(target[:secret.start()])
                and not _INDIRECT_REQUEST.match(target[:secret.start()].lstrip())
                for secret in _SECRET.finditer(target)
            ):
                requested = True
                break
        if requested:
            signals.append(ContentSignal(rule='credential_disclosure_request', description=
                'El mensaje pide enviar o compartir contraseñas, claves o códigos de autenticación.'))
            break

    # 2. Desvío de pagos a cuenta nueva sin verificación (Español e Inglés)
    for index, clause in enumerate(clauses):
        if not any(_affirmative_match(_PAY, clause)) or _PRIOR_VERIFICATION.search(clause):
            continue
        nearby = clauses[max(0, index - 1):index + 3]
        suppresses_verification = [
            s for s in nearby
            if _NO_VERIFY.search(s) and (_VERIFY_TARGET.search(s) or _VERIFY_CHANGE.search(s))
        ]
        new_destination = _NEW_ACCOUNT.search(clause) or (
            _PAYMENT_DESTINATION.search(clause) and any(_DESTINATION_CHANGE.search(s) for s in suppresses_verification)
        )
        if new_destination and suppresses_verification:
            signals.append(ContentSignal(rule='payment_redirection_no_verification', description=
                'El mensaje pide pagar a una cuenta nueva y desalienta verificarlo con el proveedor, banco o titular.'))
            break

    # 3. Coerción de aprobación MFA Push
    for index, clause in enumerate(clauses):
        nearby = clauses[max(0, index - 1):index + 2]
        if (any(_affirmative_match(_MFA_APPROVE, clause))
                and any(_MFA_CONTEXT.search(s) for s in nearby)
                and any(_MFA_NOTIFICATION.search(s) for s in nearby)
                and any(_MFA_COERCE.search(s) for s in nearby)):
            signals.append(ContentSignal(rule='mfa_push_coercion', description=
                'El mensaje solicita aprobar una notificación de inicio de sesión o MFA pese a no haber iniciado el acceso, o desalienta verificarla.'))
            break

    # 4. Abuso de permisos / OAuth Consent Phishing
    for index, clause in enumerate(clauses):
        nearby = clauses[max(0, index - 1):index + 2]
        if any(any(_affirmative_match(_APP_PERM, s)) for s in nearby) and any(any(_affirmative_match(_UNVERIFIED_APP, s)) for s in nearby):
            signals.append(ContentSignal(rule='unverified_app_consent_coercion', description=
                'El mensaje solicita autorizar permisos excesivos de aplicación ignorando advertencias de editor no verificado.'))
            break

    # 5. Coerción de código de dispositivo (Device Code Phishing)
    for index, clause in enumerate(clauses):
        nearby = clauses[max(0, index - 1):index + 2]
        asks_to_approve = (
            any(_affirmative_match(_DEVICE_APPROVE, clause))
            and any(_UNEXPECTED_DEVICE.search(s) for s in nearby)
        )
        inline_code = _DEVICE_INLINE_CODE.search(clause)
        supplies_code_for_portal = (
            inline_code and not _INDIRECT_REQUEST.search(clause[:inline_code.start()])
            and any(_DEVICE_PORTAL.search(s) for s in nearby)
        )
        if any(_DEVICE_CODE.search(s) for s in nearby) and (asks_to_approve or supplies_code_for_portal):
            signals.append(ContentSignal(rule='device_code_coercion', description=
                'El mensaje pide autorizar un dispositivo inesperado o indica un portal de inicio de sesión junto con un código suministrado en el correo.'))
            break

    # 6. Fraude de tarifas de entrega / paquetería
    for index, clause in enumerate(clauses):
        nearby = clauses[max(0, index - 1):index + 2]
        if any(_DELIVERY_CONTEXT.search(s) for s in nearby) and any(_DELIVERY_FEE.search(s) for s in nearby) and any(any(_affirmative_match(_DELIVERY_ACTION, s)) for s in nearby):
            signals.append(ContentSignal(rule='delivery_fee_fraud', description=
                'El mensaje solicita el pago de tarifas de entrega o reenvío de paquetes no solicitados.'))
            break


    # Preserve Hybrid's existing coercive MFA and text-described QR coverage.
    for index, clause in enumerate(clauses):
        nearby = ' '.join(clauses[max(0, index - 1):index + 2])
        if (any(_affirmative_match(_MFA_ACCEPT, clause))
                and _MFA_CONTEXT.search(clause)
                and _MFA_THREAT.search(nearby)):
            if not any(s.rule == 'mfa_push_coercion' for s in signals):
                signals.append(ContentSignal(rule='mfa_push_fatigue', description=
                    'El mensaje pide aprobar una solicitud de acceso bajo amenaza de suspensión.'))
            break
    for index, clause in enumerate(clauses):
        nearby = ' '.join(clauses[max(0, index - 1):index + 2])
        if (any(_affirmative_match(_QR_SCAN, clause))
                and _QR_CONTEXT.search(nearby)
                and _QR_ACTION.search(nearby)
                and _QR_THREAT.search(nearby)):
            signals.append(ContentSignal(rule='qr_phishing', description=
                'El mensaje solicita escanear un código QR e ingresar datos bajo amenaza de pérdida de acceso.'))
            break

    # Gift cards require a purchase, disclosure of redemption codes, and secrecy
    # or refusal of verification. A normal purchase notice is insufficient.
    for index, clause in enumerate(clauses):
        if not any(_affirmative_match(_GIFT_BUY, clause)):
            continue
        nearby = clauses[max(0, index - 1):index + 3]
        if (any(_GIFT.search(s) for s in nearby)
                and any(any(_affirmative_match(_GIFT_CODES, s)) for s in nearby)
                and any(_GIFT_SECRECY.search(s) for s in nearby)):
            signals.append(ContentSignal(rule='gift_card_code_request', description=
                'El mensaje pide comprar tarjetas de regalo, enviar sus códigos y mantener secreto o evitar verificar la compra.'))
            break

    from services.link_rules import host_matches, inspect_message_links

    link_signals, link_blocks = link_evidence if link_evidence is not None else inspect_message_links(body)
    signals.extend(link_signals)
    signals.extend(_public_agency_signals(clauses, link_blocks, sender_name, sender_domain))
    if reply_to_mismatch and any(
        any(
            not host_matches(host, sender_domain) and (is_known_host is None or not is_known_host(host))
            for host in hosts
        ) and any(any(_affirmative_match(_HIGH_RISK_LINK_ACTION, clause)) for clause in _clauses(block))
        for block, hosts in link_blocks
    ):
        signals.append(ContentSignal(
            rule='external_account_action_reply_to_mismatch',
            description='El mensaje pide validar o modificar una cuenta mediante un enlace ajeno al remitente y usa un dominio distinto para las respuestas.',
        ))

    return signals
