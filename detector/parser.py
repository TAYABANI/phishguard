"""Parse a raw email (.eml file or pasted text) into the fields the detector needs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


@dataclass
class Link:
    url: str
    text: str = ""  # visible link text (HTML emails only)


@dataclass
class ParsedEmail:
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    return_path: str = ""
    subject: str = ""
    auth_results: str = ""
    body_text: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    has_headers: bool = False

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_address)

    @property
    def reply_to_domain(self) -> str:
        return domain_of(self.reply_to)


def domain_of(address: str) -> str:
    _, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[1].lower().strip(">") if "@" in addr else ""


class _LinkExtractor(HTMLParser):
    """Collect <a href> links with their visible text, plus all page text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.text_parts: list[str] = []
        self._href: str | None = None
        self._link_text: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._link_text = []
        if tag in ("br", "p", "div", "tr", "li"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append(Link(url=self._href.strip(), text=" ".join("".join(self._link_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data)
        if self._href is not None:
            self._link_text.append(data)


def _html_to_text_and_links(html: str) -> tuple[str, list[Link]]:
    extractor = _LinkExtractor()
    extractor.feed(html)
    text = re.sub(r"\n\s*\n+", "\n\n", "".join(extractor.text_parts)).strip()
    return text, extractor.links


def parse_email(raw: str) -> ParsedEmail:
    """Parse raw email text. Works with full .eml files and with plain pasted bodies."""
    raw = raw.replace("\r\n", "\n")
    looks_like_headers = bool(re.match(r"^[A-Za-z-]+:\s", raw.lstrip()))
    msg = Parser(policy=policy.default).parsestr(raw) if looks_like_headers else None

    parsed = ParsedEmail()
    text_parts: list[str] = []
    links: list[Link] = []

    if msg is not None and (msg.get("From") or msg.get("Subject")):
        parsed.has_headers = True
        name, addr = parseaddr(str(msg.get("From", "")))
        parsed.from_name, parsed.from_address = name, addr
        parsed.reply_to = parseaddr(str(msg.get("Reply-To", "")))[1]
        parsed.return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
        parsed.subject = str(msg.get("Subject", ""))
        parsed.auth_results = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))

        for part in msg.walk():
            if part.is_multipart():
                continue
            filename = part.get_filename()
            if filename or part.get_content_disposition() == "attachment":
                parsed.attachments.append(filename or "(unnamed attachment)")
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except (LookupError, ValueError):
                content = part.get_payload(decode=True) or b""
                content = content.decode("utf-8", "replace") if isinstance(content, bytes) else str(content)
            if ctype == "text/html":
                text, html_links = _html_to_text_and_links(str(content))
                text_parts.append(text)
                links.extend(html_links)
            elif ctype.startswith("text/"):
                text_parts.append(str(content))
    else:
        # Plain pasted text, or pasted HTML without headers.
        if re.search(r"<(html|body|a|p|div)[\s>]", raw, re.IGNORECASE):
            text, html_links = _html_to_text_and_links(raw)
            text_parts.append(text)
            links.extend(html_links)
        else:
            text_parts.append(raw)

    parsed.body_text = "\n".join(p.strip() for p in text_parts if p.strip())

    # Add bare URLs found in the text that are not already captured as HTML links.
    seen = {link.url for link in links}
    for url in URL_RE.findall(parsed.body_text):
        url = url.rstrip(".,;:")
        if url not in seen:
            links.append(Link(url=url))
            seen.add(url)
    parsed.links = links
    return parsed
