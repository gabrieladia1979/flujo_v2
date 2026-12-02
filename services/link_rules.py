"""Offline checks for URL-shaped anchor labels that conceal another host.

Does not fetch URLs or assert reputation. Known Microsoft Safe Links wrappers
are decoded locally; only an embedded destination matching the label is safe.
"""
import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

from schemas import ContentSignal


_URL = re.compile(r'^(?:https?://|www\.)[^\s<>]+$', re.I)
_PLAIN_URL = re.compile(r'\b(?:https?://|www\.)[^\s<>"\']+', re.I)
_BLOCK_TAGS = {'p', 'div', 'li', 'td'}


def _host(value):
    value = value.strip()
    if value.startswith('//'):
        value = 'https:' + value
    if value.lower().startswith('www.'):
        value = 'https://' + value
    try:
        host = (urlsplit(value).hostname or '').lower().rstrip('.')
        return host.encode('idna').decode('ascii').removeprefix('www.')
    except (ValueError, UnicodeError):
        return ''


def _same_site(left, right):
    # Exact or destination subdomain only; never guess the public suffix.
    # Do not treat arbitrary IP address suffixes as domain relationships.
    try:
        ipaddress.ip_address(left)
        return left == right
    except ValueError:
        return left == right or right.endswith('.' + left)


def host_matches(host, domain):
    """Accept exact and dot-boundary subdomains for a known domain root."""
    return bool(domain) and _same_site(domain, host)


def _destination(value):
    host = _host(value)
    if host.endswith('.safelinks.protection.outlook.com'):
        values = parse_qs(urlsplit(value).query).get('url', [])
        if len(values) == 1 and values[0].lower().startswith(('https://', 'http://')):
            return _host(values[0])
    return host


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = []
        self.current = None
        self.anchors = []
        self.blocks = []
        self.block_text = []
        self.block_hrefs = []

    def _end_block(self):
        if self.block_hrefs:
            self.blocks.append((''.join(self.block_text), self.block_hrefs))
        self.block_text = []
        self.block_hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag in {'script', 'style', 'blockquote'}:
            self.hidden.append(tag)
        if self.hidden:
            return
        if tag == 'a':
            self.current = ((dict(attrs).get('href') or '').strip(), [])
        elif tag == 'br':
            self.block_text.append(' ')
            if self.current:
                self.current[1].append(' ')
        elif tag in _BLOCK_TAGS:
            self._end_block()

    def handle_data(self, data):
        if self.hidden:
            return
        self.block_text.append(data)
        if self.current:
            self.current[1].append(data)
        else:
            for line in data.splitlines():
                if not line.lstrip().startswith('>'):
                    self.block_hrefs.extend(url.rstrip('.,;:!?)]') for url in _PLAIN_URL.findall(line))

    def handle_endtag(self, tag):
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()
        elif tag == 'a' and self.current:
            self.anchors.append((self.current[0], ''.join(self.current[1]).strip()))
            self.block_hrefs.append(self.current[0])
            self.current = None
        elif not self.hidden and tag in _BLOCK_TAGS:
            self._end_block()


def _parse(body):
    parser = _Anchors()
    parser.feed(body or '')
    parser.close()
    parser._end_block()
    return parser


def _active_link_blocks(blocks):
    for block, hrefs in blocks:
        hosts = {
            _destination(href)
            for href in hrefs if href.lower().startswith(('https://', 'http://', '//', 'www.'))
        } - {''}
        if hosts:
            yield block, hosts


def _mismatch_signals(anchors):
    for href, label in anchors:
        # Brand labels or buttons alone make no claim about a URL destination.
        if not _URL.fullmatch(label) or not href.lower().startswith(('https://', 'http://', '//')):
            continue
        shown, actual = _host(label), _destination(href)
        if shown and actual and not _same_site(shown, actual):
            yield ContentSignal(rule='displayed_url_destination_mismatch', description=
                'Un enlace muestra una dirección web pero apunta a un dominio diferente; verifique el destino por un canal independiente.')
            return


def inspect_message_links(body):
    """Collect displayed-destination mismatches and actual hosts with their surrounding text."""
    parsed = _parse(body)
    return list(_mismatch_signals(parsed.anchors)), list(_active_link_blocks(parsed.blocks))


def detect_link_signals(body):
    return list(_mismatch_signals(_parse(body).anchors))
