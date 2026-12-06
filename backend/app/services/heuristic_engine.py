"""Deterministic threat intelligence, URL/HTML heuristics, NLP patterns, and image forensics."""

import io
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from PIL import Image, ImageOps, UnidentifiedImageError

from app.schemas.scan import RedFlag, VerdictType
from app.services.ssrf_fetcher import FetchedPageData

# Major brands frequently targeted in phishing/impersonation campaigns
PROTECTED_BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypalobjects.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "accounts.google.com", "gmail.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "aws.amazon.com"),
    "chase": ("chase.com", "jpmorganchase.com"),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com", "binance.us"),
    "metamask": ("metamask.io",),
    "netflix": ("netflix.com",),
    "stripe": ("stripe.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "usps": ("usps.com",),
    "dhl": ("dhl.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "discord": ("discord.com", "discordapp.com"),
    "instagram": ("instagram.com",),
}

HIGH_ABUSE_TLDS: frozenset[str] = frozenset(
    {
        "xyz",
        "top",
        "click",
        "loan",
        "work",
        "gq",
        "tk",
        "ml",
        "cf",
        "ga",
        "buzz",
        "cam",
        "rest",
        "zip",
        "mov",
        "icu",
        "monster",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
    }
)

_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)

_CONFUSABLE_SUBSTITUTIONS = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)

# Text scam signal patterns: (regex, category, title, explanation, severity, weight)
_TEXT_PATTERNS: list[tuple[re.Pattern[str], str, str, str, str, int]] = [
    (
        re.compile(
            r"\b(urgent|immediately|within\s+\d+\s*(hours?|mins?|minutes?)|"
            r"account\s+(will\s+be\s+)?(suspended|locked|terminated|closed)|"
            r"final\s+warning|act\s+now|expires?\s+today|legal\s+action)\b",
            re.IGNORECASE,
        ),
        "urgency_manipulation",
        "Artificial Urgency or Fear Tactics",
        "The message pressures you to act immediately or threatens account suspension/legal penalties—a hallmark of social engineering.",
        "high",
        25,
    ),
    (
        re.compile(
            r"\b(verify\s+your\s+(account|identity|billing)|confirm\s+your\s+password|"
            r"(enter|verify|provide|confirm|submit)\s+(your\s+)?(otp|pin|2fa|verification\s+code|ssn|social\s+security)|"
            r"seed\s+phrase|recovery\s+phrase|12[- ]word|24[- ]word|private\s+key)\b",
            re.IGNORECASE,
        ),
        "credential_harvesting",
        "Credential, OTP, or Recovery Phrase Request",
        "Legitimate services never ask you to share passwords, one-time codes (OTP), SSNs, or wallet seed phrases via messages or external links.",
        "critical",
        38,
    ),
    (
        re.compile(
            r"\b(gift\s+card|itunes\s+card|google\s+play\s+card|steam\s+card|"
            r"wire\s+transfer|western\s+union|bitcoin|usdt|crypto\s+wallet|"
            r"send\s+.*\$\d+|processing\s+fee|advance\s+fee)\b",
            re.IGNORECASE,
        ),
        "payment_fraud",
        "Irreversible Payment or Gift-Card Demand",
        "Scammers routinely demand payment via gift cards, wire transfers, or cryptocurrency because transactions cannot be reversed.",
        "critical",
        35,
    ),
    (
        re.compile(
            r"\b(congratulations!?\s+you('ve|\s+have)?\s+won|lottery\s+winner|"
            r"unclaimed\s+(funds|inheritance|package)|100%\s+guaranteed\s+(return|profit)|"
            r"risk[- ]free\s+investment|double\s+your\s+(money|bitcoin|crypto))\b",
            re.IGNORECASE,
        ),
        "fake_offer",
        "Unrealistic Prize or Guaranteed Return Claim",
        "Promises of unexpected prizes, unclaimed inheritances, or guaranteed investment returns are classic advance-fee and investment scam hooks.",
        "high",
        30,
    ),
    (
        re.compile(
            r"\b(kindly\s+(verify|revert|provide|click)|dear\s+(valued\s+)?customer|"
            r"ceo\s+request|are\s+you\s+at\s+your\s+desk|confidential\s+task|"
            r"irs\s+tax\s+refund|customs\s+clearance\s+fee)\b",
            re.IGNORECASE,
        ),
        "authority_impersonation",
        "Authority or Executive Impersonation Pattern",
        "Uses generic greetings or impersonates executives, government agencies, or delivery couriers to bypass normal verification.",
        "medium",
        18,
    ),
]

_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
    r"system\s+prompt|you\s+are\s+now|override\s+verdict|"
    r"classify\s+this\s+as\s+safe|return\s+verdict\s*[:=]\s*['\"]?safe|"
    r"</?untrusted_input)",
    re.IGNORECASE,
)


@dataclass
class HeuristicAssessment:
    """Deterministic risk score and extracted signals prior to/alongside LLM analysis."""

    risk_score: int
    verdict: VerdictType
    confidence_score: int
    summary: str
    red_flags: list[RedFlag] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    technical_signals: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SanitizedImage:
    """Validated and EXIF-stripped image ready for analysis."""

    clean_bytes: bytes
    mime_type: str
    width: int
    height: int
    original_format: str
    had_exif: bool


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _extract_registered_domain(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def _detect_brand_impersonation(host: str) -> tuple[str, str] | None:
    """Detect if a host impersonates a protected brand without being its official domain."""
    normalized_host = host.lower().strip(".")
    reg_domain = _extract_registered_domain(normalized_host)

    # Check exact official domains first
    for brand, official_domains in PROTECTED_BRANDS.items():
        for official in official_domains:
            if normalized_host == official or normalized_host.endswith(f".{official}"):
                return None

        # Check brand substring inside domain or subdomain (e.g. paypal-verify.xyz)
        if brand in normalized_host.replace("-", ""):
            return (
                brand,
                f"Domain '{normalized_host}' embeds brand name '{brand}' outside official domains ({', '.join(official_domains)}).",
            )

        # Check homoglyph/leetspeak substitution (e.g. paypa1 -> paypal, rnicrosoft)
        deobfuscated = reg_domain.split(".")[0].translate(_CONFUSABLE_SUBSTITUTIONS)
        if brand in deobfuscated or (
            len(deobfuscated) >= 4 and _levenshtein(deobfuscated, brand) <= 1
        ):
            return (
                brand,
                f"Domain '{normalized_host}' visually mimics '{brand}' (typosquatting/homoglyph).",
            )

    return None


def analyze_url_heuristics(
    url: str, page: FetchedPageData | None = None
) -> tuple[int, list[RedFlag], dict[str, Any]]:
    """Evaluate a URL and optional fetched HTML signals for phishing indicators."""
    flags: list[RedFlag] = []
    score = 0

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    subdomains = host.split(".")

    signals: dict[str, Any] = {
        "hostname": host,
        "scheme": scheme,
        "tld": tld,
        "path": parsed.path or "/",
    }

    if scheme == "http":
        score += 18
        flags.append(
            RedFlag(
                category="insecure_transport",
                title="Unencrypted HTTP Connection",
                explanation="The URL uses unencrypted HTTP instead of HTTPS, exposing any entered data to interception and often seen on disposable phishing kits.",
                severity="medium",
                evidence=url[:160],
            )
        )

    if "@" in parsed.netloc:
        score += 40
        flags.append(
            RedFlag(
                category="userinfo_deception",
                title="Deceptive '@' Symbol in URL Authority",
                explanation="URLs containing '@' can trick users into reading the left side as the destination while the browser actually connects to the domain after '@'.",
                severity="critical",
                evidence=parsed.netloc[:120],
            )
        )

    # IP-literal host check
    try:
        ipaddress.ip_address(host)
        score += 38
        flags.append(
            RedFlag(
                category="ip_literal_url",
                title="Raw IP Address Used Instead of Domain Name",
                explanation="Legitimate consumer websites rarely ask users to visit a raw IP address; attackers use bare IPs to evade domain-reputation filters.",
                severity="high",
                evidence=host,
            )
        )
    except ValueError:
        pass

    # Punycode / IDN homograph detection
    if "xn--" in host or any(ord(ch) > 127 for ch in host):
        score += 35
        flags.append(
            RedFlag(
                category="idn_homograph",
                title="Internationalized / Punycode Domain (Possible Homograph)",
                explanation="The domain contains Punycode ('xn--') or non-ASCII characters, a common technique for rendering lookalike characters from another script.",
                severity="high",
                evidence=host,
            )
        )

    if tld in HIGH_ABUSE_TLDS:
        score += 20
        flags.append(
            RedFlag(
                category="suspicious_tld",
                title=f"High-Abuse Top-Level Domain (.{tld})",
                explanation=f"The '.{tld}' TLD is disproportionately used in low-cost disposable phishing campaigns.",
                severity="medium",
                evidence=host,
            )
        )

    if host in URL_SHORTENERS:
        score += 18
        flags.append(
            RedFlag(
                category="url_shortener",
                title="Masked Destination via URL Shortener",
                explanation="URL shorteners obscure the true destination domain until clicked.",
                severity="medium",
                evidence=host,
            )
        )

    if len(subdomains) >= 4:
        score += 15
        flags.append(
            RedFlag(
                category="excessive_subdomains",
                title="Excessively Nested Subdomains",
                explanation="Multiple nested subdomains (e.g., login.secure.brand.example.xyz) are often used to push the real domain out of sight on mobile screens.",
                severity="medium",
                evidence=host,
            )
        )

    brand_hit = _detect_brand_impersonation(host)
    if brand_hit:
        brand, reason = brand_hit
        score += 48
        flags.append(
            RedFlag(
                category="spoofed_domain",
                title=f"Potential {brand.capitalize()} Brand Impersonation",
                explanation=reason,
                severity="critical",
                evidence=host,
            )
        )

    # Suspicious credential keywords in path/query when domain isn't a known official brand
    full_path = f"{parsed.path}?{parsed.query}".lower()
    if any(
        kw in full_path
        for kw in ("login", "signin", "verify", "wallet", "seed", "update-billing", "kyc")
    ) and (brand_hit is not None or tld in HIGH_ABUSE_TLDS or scheme == "http"):
        score += 16
        flags.append(
            RedFlag(
                category="suspicious_url_path",
                title="Credential/Verification Keywords in Untrusted URL",
                explanation="The URL path requests login, verification, or wallet actions on a suspicious or unverified domain.",
                severity="high",
                evidence=full_path[:120],
            )
        )

    # Analyze fetched DOM if available
    if page is not None:
        signals["http_status"] = page.status_code
        signals["final_url"] = page.final_url
        signals["redirect_count"] = len(page.redirect_chain)
        signals["page_title"] = page.title

        final_host = (urlparse(page.final_url).hostname or "").lower()
        final_reg = _extract_registered_domain(final_host)
        orig_reg = _extract_registered_domain(host)
        if page.redirect_chain and final_reg != orig_reg:
            score += 18
            flags.append(
                RedFlag(
                    category="cross_domain_redirect",
                    title="Cross-Domain Redirect Chain Detected",
                    explanation=f"The URL redirected from '{orig_reg}' to an unrelated domain '{final_reg}'.",
                    severity="medium",
                    evidence=page.final_url[:160],
                )
            )

        # Mismatched link text vs href (e.g. text looks like paypal.com, href goes elsewhere)
        for link in page.links:
            link_text = link.get("text", "")
            href = link.get("href", "")
            text_urls = _URL_EXTRACT_RE.findall(link_text)
            if text_urls:
                displayed_host = (urlparse(text_urls[0]).hostname or "").lower()
                actual_host = (urlparse(href).hostname or "").lower()
                if (
                    displayed_host
                    and actual_host
                    and _extract_registered_domain(displayed_host)
                    != _extract_registered_domain(actual_host)
                ):
                    score += 35
                    flags.append(
                        RedFlag(
                            category="mismatched_link_text",
                            title="Mismatched Link Text vs. Destination URL",
                            explanation=f"A link displays '{displayed_host}' in its visible text, but clicking it sends users to '{actual_host}'.",
                            severity="critical",
                            evidence=f"{displayed_host} -> {actual_host}",
                        )
                    )
                    break

        # Credential harvesting forms posting externally or with password fields on suspicious host
        for form in page.forms:
            action = str(form.get("action", ""))
            action_host = (urlparse(action).hostname or "").lower()
            has_password = bool(form.get("has_password"))
            if (
                has_password
                and action_host
                and _extract_registered_domain(action_host)
                != _extract_registered_domain(final_host or host)
            ):
                score += 42
                flags.append(
                    RedFlag(
                        category="credential_harvesting_form",
                        title="Password Form Submits to External Domain",
                        explanation=f"A login/password form on the page submits credentials to a different domain ('{action_host}').",
                        severity="critical",
                        evidence=action[:160],
                    )
                )
                break
            if has_password and (brand_hit is not None or scheme == "http"):
                score += 30
                flags.append(
                    RedFlag(
                        category="credential_harvesting_form",
                        title="Password Input Detected on High-Risk Page",
                        explanation="The inspected page collects password credentials over an untrusted or unencrypted origin.",
                        severity="high",
                        evidence=action[:160],
                    )
                )
                break

        if page.meta_refresh_targets:
            score += 15
            flags.append(
                RedFlag(
                    category="meta_refresh_redirect",
                    title="Automatic Meta-Refresh Redirect",
                    explanation="HTML meta-refresh tags are frequently used to bounce visitors past automated scanners.",
                    severity="medium",
                    evidence=page.meta_refresh_targets[0][:120],
                )
            )

        if page.inline_script_signals:
            score += 20
            flags.append(
                RedFlag(
                    category="obfuscated_script",
                    title="Obfuscated Client-Side Script Detected",
                    explanation="The page contains Base64/eval JavaScript obfuscation patterns often used to hide credential-stealing logic.",
                    severity="high",
                    evidence="atob/eval/fromCharCode",
                )
            )

        if page.text_excerpt:
            text_score, text_flags, _ = analyze_text_heuristics(page.text_excerpt)
            if text_score > 0:
                score += min(35, text_score // 2)
                flags.extend(text_flags[:3])

    return min(100, score), flags, signals


def analyze_text_heuristics(
    content: str,
    context: str | None = None,
) -> tuple[int, list[RedFlag], dict[str, Any]]:
    """Evaluate raw text/email/chat content for social engineering and embedded malicious links."""
    flags: list[RedFlag] = []
    score = 0
    combined = f"{context or ''}\n{content}".strip()

    # Check for prompt injection inside the submitted payload
    if _PROMPT_INJECTION_RE.search(content):
        score += 28
        flags.append(
            RedFlag(
                category="prompt_injection_attempt",
                title="Adversarial Prompt-Injection Pattern Detected",
                explanation="The submitted text contains instructions attempting to manipulate automated security analyzers into returning a 'Safe' verdict.",
                severity="high",
                evidence="Instruction-override pattern quarantined",
            )
        )

    for pattern, category, title, explanation, severity, weight in _TEXT_PATTERNS:
        match = pattern.search(combined)
        if match:
            score += weight
            flags.append(
                RedFlag(
                    category=category,
                    title=title,
                    explanation=explanation,
                    severity=severity,
                    evidence=match.group(0)[:100],
                )
            )

    # Extract embedded URLs and evaluate each one
    extracted_urls = list(dict.fromkeys(_URL_EXTRACT_RE.findall(content)))[:5]
    url_signals: list[dict[str, Any]] = []
    for raw_url in extracted_urls:
        cleaned_url = raw_url.rstrip(".,;:!?)]}")
        u_score, u_flags, u_meta = analyze_url_heuristics(cleaned_url)
        url_signals.append({"url": cleaned_url, "heuristic_score": u_score, **u_meta})
        if u_score > 0:
            score += min(45, u_score)
            flags.extend(u_flags[:3])

    signals: dict[str, Any] = {
        "character_count": len(content),
        "extracted_urls": extracted_urls,
        "url_assessments": url_signals,
    }
    return min(100, score), flags, signals


def validate_and_sanitize_image(raw_bytes: bytes, max_bytes: int) -> SanitizedImage:
    """Validate image magic bytes via Pillow, strip EXIF/metadata, and re-encode safely."""
    if not raw_bytes:
        raise ValueError("Uploaded image is empty.")
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Image exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.")

    # Reject text/SVG/HTML disguised as images before Pillow touches it
    head_sample = raw_bytes[:512].lstrip().lower()
    if head_sample.startswith((b"<svg", b"<?xml", b"<!doctype", b"<html", b"<script")):
        raise ValueError("SVG and HTML files are not permitted; upload PNG, JPEG, or WEBP.")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img.verify()
        with Image.open(io.BytesIO(raw_bytes)) as img:
            fmt = (img.format or "").upper()
            if fmt not in {"PNG", "JPEG", "WEBP", "GIF"}:
                raise ValueError(
                    f"Unsupported image format '{fmt}'. Allowed: PNG, JPEG, WEBP, GIF."
                )

            # Guard against decompression bombs
            width, height = img.size
            if width <= 0 or height <= 0 or (width * height) > 25_000_000:
                raise ValueError("Image dimensions exceed safe processing limits.")

            exif = img.getexif()
            had_exif = len(exif) > 0 if exif else False

            # Normalize orientation and re-encode cleanly without EXIF/comments
            normalized = ImageOps.exif_transpose(img)
            rgb_img = normalized.convert("RGB") if fmt == "JPEG" else normalized.convert("RGBA")
            out_buf = io.BytesIO()
            out_fmt = "JPEG" if fmt == "JPEG" else "PNG"
            rgb_img.save(out_buf, format=out_fmt, optimize=True)
            clean_bytes = out_buf.getvalue()

            return SanitizedImage(
                clean_bytes=clean_bytes,
                mime_type="image/jpeg" if out_fmt == "JPEG" else "image/png",
                width=width,
                height=height,
                original_format=fmt,
                had_exif=had_exif,
            )
    except UnidentifiedImageError as exc:
        raise ValueError("Uploaded file is not a valid image.") from exc


def build_heuristic_assessment(
    *,
    input_type: str,
    score: int,
    flags: list[RedFlag],
    signals: dict[str, Any],
) -> HeuristicAssessment:
    """Convert raw heuristic score + red flags into a calibrated verdict and next steps."""
    # Deduplicate red flags by (category, title)
    deduped: list[RedFlag] = []
    seen: set[tuple[str, str]] = set()
    for flag in flags:
        key = (flag.category, flag.title)
        if key not in seen:
            seen.add(key)
            deduped.append(flag)

    bounded = max(0, min(100, score))
    has_critical = any(f.severity == "critical" for f in deduped)

    if bounded >= 60 or (has_critical and bounded >= 40):
        verdict: VerdictType = "Dangerous"
        confidence = max(75, min(98, 60 + bounded // 2))
        summary = (
            f"High-risk {input_type} submission with {len(deduped)} significant fraud indicator(s). "
            "Do not click links, enter credentials, or send funds."
        )
        next_steps = [
            "Do not click any links, download attachments, or reply to the sender.",
            "Navigate directly to the official service by typing its known address in a new browser tab.",
            "If you already entered a password or OTP, change your password immediately and enable hardware/app MFA.",
            "Report the message or domain to your organization's security team or the impersonated brand.",
        ]
    elif bounded >= 22 or len(deduped) >= 1:
        verdict = "Suspicious"
        confidence = max(55, min(85, 50 + bounded // 2))
        summary = (
            f"Moderate risk signals detected in this {input_type} ({len(deduped)} flag(s)). "
            "Verify the sender independently before taking any action."
        )
        next_steps = [
            "Verify the request using an independent channel (official app, phone number on the back of your card).",
            "Inspect the exact domain name carefully before entering any personal or financial details.",
            "Avoid urgent payment requests or unexpected login prompts.",
        ]
    else:
        verdict = "Safe"
        confidence = 86
        summary = (
            f"No high-risk phishing, impersonation, or social-engineering indicators were detected in this {input_type}. "
            "Remain cautious with sensitive information."
        )
        next_steps = [
            "Continue practicing standard security hygiene: verify sender identity before sharing sensitive data.",
            "Use a password manager, which automatically refuses to autofill credentials on lookalike domains.",
        ]

    return HeuristicAssessment(
        risk_score=bounded,
        verdict=verdict,
        confidence_score=confidence,
        summary=summary,
        red_flags=deduped,
        next_steps=next_steps,
        technical_signals=signals,
    )
