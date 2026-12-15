"""Domain, case-sensitivity, and Copilot autocorrect normalization for ERP write fields."""
from __future__ import annotations

import difflib
import math
import re
from datetime import date, datetime, timedelta

_UPPERCASE_CODE_FIELDS: frozenset[str] = frozenset(
    {"vendor_code", "order_number", "po_number", "sku"}
)
_CAPITALIZED_NAME_FIELDS: frozenset[str] = frozenset(
    {"vendor_name", "customer_name", "item_name", "warehouse_location"}
)
_POSITIVE_DECIMAL_FIELDS: frozenset[str] = frozenset(
    {"unit_price", "unit_cost", "total_amount", "total_cost"}
)
_NON_NEGATIVE_INT_FIELDS: frozenset[str] = frozenset({"quantity_on_hand", "reorder_level"})
_INT_FIELDS: frozenset[str] = frozenset({"quantity", "vendor_id", "quantity_on_hand", "reorder_level"})
_DATE_FIELDS: frozenset[str] = frozenset({"order_date", "expected_date"})

STATUS_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "sales_orders": ("PENDING", "CONFIRMED", "SHIPPED", "DELIVERED", "CANCELLED"),
    "purchase_orders": ("DRAFT", "APPROVED", "ORDERED", "RECEIVED", "CANCELLED"),
}
_STATUS_ALLOWLIST = STATUS_ALLOWLIST

_STATUS_ALIASES_BY_TABLE: dict[str, dict[str, str]] = {
    "sales_orders": {
        # PENDING
        "pending": "PENDING",
        "pend": "PENDING",
        "pnd": "PENDING",
        "pnding": "PENDING",
        "pendng": "PENDING",
        "peding": "PENDING",
        "pedning": "PENDING",
        "open": "PENDING",
        "new": "PENDING",
        "wait": "PENDING",
        "waiting": "PENDING",
        "await": "PENDING",
        "awaiting": "PENDING",
        "hold": "PENDING",
        "on hold": "PENDING",
        "onhold": "PENDING",
        "queue": "PENDING",
        "queued": "PENDING",
        "in progress": "PENDING",
        "inprogress": "PENDING",
        "processing": "PENDING",
        "unconfirmed": "PENDING",
        # CONFIRMED
        "confirm": "CONFIRMED",
        "confirmed": "CONFIRMED",
        "confrm": "CONFIRMED",
        "confrmd": "CONFIRMED",
        "confrmed": "CONFIRMED",
        "confrim": "CONFIRMED",
        "confrimed": "CONFIRMED",
        "comfirm": "CONFIRMED",
        "comfirmed": "CONFIRMED",
        "confim": "CONFIRMED",
        "confimed": "CONFIRMED",
        "confirmd": "CONFIRMED",
        "conferm": "CONFIRMED",
        "confermed": "CONFIRMED",
        "cnf": "CONFIRMED",
        "cnfrm": "CONFIRMED",
        "cnfrmd": "CONFIRMED",
        "accept": "CONFIRMED",
        "accepted": "CONFIRMED",
        "approve": "CONFIRMED",
        "approved": "CONFIRMED",
        "book": "CONFIRMED",
        "booked": "CONFIRMED",
        "verify": "CONFIRMED",
        "verified": "CONFIRMED",
        "ok": "CONFIRMED",
        "okay": "CONFIRMED",
        # SHIPPED
        "ship": "SHIPPED",
        "shipped": "SHIPPED",
        "shiped": "SHIPPED",
        "shiping": "SHIPPED",
        "shipping": "SHIPPED",
        "shppd": "SHIPPED",
        "shpd": "SHIPPED",
        "dispatch": "SHIPPED",
        "dispatched": "SHIPPED",
        "despatch": "SHIPPED",
        "despatched": "SHIPPED",
        "send": "SHIPPED",
        "sent": "SHIPPED",
        "transit": "SHIPPED",
        "in transit": "SHIPPED",
        "intransit": "SHIPPED",
        # DELIVERED
        "deliver": "DELIVERED",
        "delivered": "DELIVERED",
        "delivrd": "DELIVERED",
        "delivred": "DELIVERED",
        "deliever": "DELIVERED",
        "delievered": "DELIVERED",
        "delivry": "DELIVERED",
        "delivery": "DELIVERED",
        "dlvr": "DELIVERED",
        "dlvrd": "DELIVERED",
        "complete": "DELIVERED",
        "completed": "DELIVERED",
        "done": "DELIVERED",
        "finish": "DELIVERED",
        "finished": "DELIVERED",
        "fulfil": "DELIVERED",
        "fulfilled": "DELIVERED",
        "fulfill": "DELIVERED",
        "receive": "DELIVERED",
        "received": "DELIVERED",
        "arrived": "DELIVERED",
        # CANCELLED
        "cancel": "CANCELLED",
        "canceled": "CANCELLED",
        "cancelled": "CANCELLED",
        "cancle": "CANCELLED",
        "cancled": "CANCELLED",
        "canceld": "CANCELLED",
        "cncl": "CANCELLED",
        "cncld": "CANCELLED",
        "cxl": "CANCELLED",
        "abort": "CANCELLED",
        "aborted": "CANCELLED",
        "void": "CANCELLED",
        "voided": "CANCELLED",
        "reject": "CANCELLED",
        "rejected": "CANCELLED",
    },
    "purchase_orders": {
        # DRAFT
        "draft": "DRAFT",
        "drafted": "DRAFT",
        "drft": "DRAFT",
        "new": "DRAFT",
        "open": "DRAFT",
        "quote": "DRAFT",
        "quoted": "DRAFT",
        "initial": "DRAFT",
        "prepare": "DRAFT",
        "prepared": "DRAFT",
        "pending": "DRAFT",
        "pend": "DRAFT",
        # APPROVED
        "approve": "APPROVED",
        "approved": "APPROVED",
        "aproved": "APPROVED",
        "approvd": "APPROVED",
        "approv": "APPROVED",
        "apporved": "APPROVED",
        "apprvd": "APPROVED",
        "aprv": "APPROVED",
        "confirm": "APPROVED",
        "confirmed": "APPROVED",
        "accept": "APPROVED",
        "accepted": "APPROVED",
        "authorize": "APPROVED",
        "authorized": "APPROVED",
        "authorised": "APPROVED",
        "sanctioned": "APPROVED",
        "ok": "APPROVED",
        # ORDERED
        "order": "ORDERED",
        "ordered": "ORDERED",
        "ordr": "ORDERED",
        "ordred": "ORDERED",
        "ordrd": "ORDERED",
        "oder": "ORDERED",
        "odered": "ORDERED",
        "place": "ORDERED",
        "placed": "ORDERED",
        "send": "ORDERED",
        "sent": "ORDERED",
        "issue": "ORDERED",
        "issued": "ORDERED",
        "submit": "ORDERED",
        "submitted": "ORDERED",
        "active": "ORDERED",
        "ship": "ORDERED",
        "shipped": "ORDERED",
        # RECEIVED
        "receive": "RECEIVED",
        "received": "RECEIVED",
        "recieve": "RECEIVED",
        "recieved": "RECEIVED",
        "recived": "RECEIVED",
        "receved": "RECEIVED",
        "rcvd": "RECEIVED",
        "recv": "RECEIVED",
        "rcv": "RECEIVED",
        "deliver": "RECEIVED",
        "delivered": "RECEIVED",
        "delivred": "RECEIVED",
        "arrived": "RECEIVED",
        "complete": "RECEIVED",
        "completed": "RECEIVED",
        "done": "RECEIVED",
        "stocked": "RECEIVED",
        "inward": "RECEIVED",
        "grn": "RECEIVED",
        # CANCELLED
        "cancel": "CANCELLED",
        "canceled": "CANCELLED",
        "cancelled": "CANCELLED",
        "cancle": "CANCELLED",
        "cancled": "CANCELLED",
        "canceld": "CANCELLED",
        "cncl": "CANCELLED",
        "cncld": "CANCELLED",
        "cxl": "CANCELLED",
        "abort": "CANCELLED",
        "aborted": "CANCELLED",
        "void": "CANCELLED",
        "voided": "CANCELLED",
        "reject": "CANCELLED",
        "rejected": "CANCELLED",
    },
}

_STATUS_ALIASES_ANY: dict[str, str] = {
    **_STATUS_ALIASES_BY_TABLE["purchase_orders"],
    **_STATUS_ALIASES_BY_TABLE["sales_orders"],
}

_PAYMENT_TERMS_RE = re.compile(r"^(NET-?(15|30|45|60|90)|COD|PREPAID)$", re.I)
_PAYMENT_TERM_ALIASES: dict[str, str] = {
    "cod": "COD",
    "cash": "COD",
    "cash on delivery": "COD",
    "pay on delivery": "COD",
    "collect on delivery": "COD",
    "prepaid": "PREPAID",
    "pre paid": "PREPAID",
    "prepay": "PREPAID",
    "prepayment": "PREPAID",
    "prepiad": "PREPAID",
    "prpaid": "PREPAID",
    "prepaied": "PREPAID",
    "advance": "PREPAID",
    "in advance": "PREPAID",
    "upfront": "PREPAID",
}
_NET_DAY_RE = re.compile(
    r"^(?:n[eai]?t?[\s_-]*|within[\s_-]+|due[\s_-]+)?(15|30|45|60|90)(?:[\s_-]*days?)?$",
    re.I,
)

_CODE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,31}$")
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_COMMON_EMAIL_DOMAINS: dict[str, str] = {
    "gmial.com": "gmail.com",
    "gamil.com": "gmail.com",
    "gmal.com": "gmail.com",
    "gnail.com": "gmail.com",
    "gmail.con": "gmail.com",
    "gmail.coom": "gmail.com",
    "yaho.com": "yahoo.com",
    "yahooo.com": "yahoo.com",
    "yahoo.con": "yahoo.com",
    "hotmal.com": "hotmail.com",
    "hotmail.con": "hotmail.com",
    "outlok.com": "outlook.com",
    "outlook.con": "outlook.com",
}

_KNOWN_CATEGORIES: dict[str, str] = {
    "machining": "Machining",
    "automation": "Automation",
    "seals": "Seals",
    "sensors": "Sensors",
    "hydraulics": "Hydraulics",
    "fasteners": "Fasteners",
    "controls": "Controls",
    "structural": "Structural",
    "electrical": "Electrical",
    "packaging": "Packaging",
    "tracking": "Tracking",
    "coldchain": "ColdChain",
    "cold chain": "ColdChain",
    "robotics": "Robotics",
    "telematics": "Telematics",
    "consumables": "Consumables",
    "power": "Power",
    "security": "Security",
    "handling": "Handling",
    "dock": "Dock",
    "hardware": "Hardware",
    "electronics": "Electronics",
    "software": "Software",
    "mechanical": "Mechanical",
    "tools": "Tools",
    "safety": "Safety",
    "logistics": "Logistics",
    "supplies": "Supplies",
    "components": "Components",
}

_NAME_WORD_TYPOS: dict[str, str] = {
    "technlogy": "Technology",
    "techonology": "Technology",
    "technolgy": "Technology",
    "tecnology": "Technology",
    "technolog": "Technology",
    "techology": "Technology",
    "manufacuring": "Manufacturing",
    "manufactring": "Manufacturing",
    "manufaturing": "Manufacturing",
    "manfacturing": "Manufacturing",
    "solutons": "Solutions",
    "soutions": "Solutions",
    "soltuions": "Solutions",
    "solutins": "Solutions",
    "logstics": "Logistics",
    "logistcs": "Logistics",
    "logisitics": "Logistics",
    "industres": "Industries",
    "indstries": "Industries",
    "indutries": "Industries",
    "enterprses": "Enterprises",
    "entperprises": "Enterprises",
    "internatonal": "International",
    "interntional": "International",
    "systms": "Systems",
    "sysems": "Systems",
    "supplis": "Supplies",
    "suplies": "Supplies",
    "supples": "Supplies",
    "corporaton": "Corporation",
    "corpration": "Corporation",
    "servces": "Services",
    "serivces": "Services",
    "electroincs": "Electronics",
    "electrnics": "Electronics",
    "engineeing": "Engineering",
    "engneering": "Engineering",
    "enginering": "Engineering",
}

_COUNTRY_SYNONYMS: dict[str, str] = {
    "u.s.": "US",
    "u.s": "US",
    "u.s.a.": "USA",
    "u.s.a": "USA",
    "u.k.": "UK",
    "u.k": "UK",
    "u.a.e.": "UAE",
    "u.a.e": "UAE",
    "england": "United Kingdom",
    "britain": "United Kingdom",
    "great britain": "United Kingdom",
    "america": "United States",
    "united state": "United States",
    "holland": "Netherlands",
    "netherland": "Netherlands",
    "korea": "South Korea",
    "emirates": "United Arab Emirates",
    "united arab emirate": "United Arab Emirates",
    "bharat": "India",
    "indai": "India",
    "inda": "India",
    "deutschland": "Germany",
    "germny": "Germany",
    "nippon": "Japan",
    "philipines": "Philippines",
    "phillipines": "Philippines",
}

_COUNTRY_CANONICAL_NAMES: dict[str, str] = {
    "afghanistan": "Afghanistan",
    "albania": "Albania",
    "algeria": "Algeria",
    "argentina": "Argentina",
    "australia": "Australia",
    "austria": "Austria",
    "bangladesh": "Bangladesh",
    "belgium": "Belgium",
    "brazil": "Brazil",
    "bulgaria": "Bulgaria",
    "canada": "Canada",
    "chile": "Chile",
    "china": "China",
    "colombia": "Colombia",
    "croatia": "Croatia",
    "czechia": "Czechia",
    "czech republic": "Czech Republic",
    "denmark": "Denmark",
    "egypt": "Egypt",
    "estonia": "Estonia",
    "finland": "Finland",
    "france": "France",
    "germany": "Germany",
    "greece": "Greece",
    "hong kong": "Hong Kong",
    "hungary": "Hungary",
    "iceland": "Iceland",
    "india": "India",
    "indonesia": "Indonesia",
    "ireland": "Ireland",
    "israel": "Israel",
    "italy": "Italy",
    "japan": "Japan",
    "kenya": "Kenya",
    "south korea": "South Korea",
    "kuwait": "Kuwait",
    "latvia": "Latvia",
    "lithuania": "Lithuania",
    "luxembourg": "Luxembourg",
    "malaysia": "Malaysia",
    "mexico": "Mexico",
    "morocco": "Morocco",
    "netherlands": "Netherlands",
    "new zealand": "New Zealand",
    "nigeria": "Nigeria",
    "norway": "Norway",
    "oman": "Oman",
    "pakistan": "Pakistan",
    "peru": "Peru",
    "philippines": "Philippines",
    "poland": "Poland",
    "portugal": "Portugal",
    "qatar": "Qatar",
    "romania": "Romania",
    "russia": "Russia",
    "saudi arabia": "Saudi Arabia",
    "singapore": "Singapore",
    "slovakia": "Slovakia",
    "slovenia": "Slovenia",
    "south africa": "South Africa",
    "spain": "Spain",
    "sri lanka": "Sri Lanka",
    "sweden": "Sweden",
    "switzerland": "Switzerland",
    "taiwan": "Taiwan",
    "thailand": "Thailand",
    "turkey": "Turkey",
    "turkiye": "Turkiye",
    "united arab emirates": "United Arab Emirates",
    "ukraine": "Ukraine",
    "united kingdom": "United Kingdom",
    "united states": "United States",
    "united states of america": "United States of America",
    "uruguay": "Uruguay",
    "vietnam": "Vietnam",
}

_ISO_COUNTRY_TOKENS: frozenset[str] = frozenset(
    {
        "af", "afg", "al", "alb", "dz", "dza", "ar", "arg", "au", "aus",
        "at", "aut", "bd", "bgd", "be", "bel", "br", "bra", "bg", "bgr",
        "ca", "can", "cl", "chl", "cn", "chn", "co", "col", "hr", "hrv",
        "cz", "cze", "dk", "dnk", "eg", "egy", "ee", "est", "fi", "fin",
        "fr", "fra", "de", "deu", "ger", "gr", "grc", "hk", "hkg", "hu", "hun",
        "is", "isl", "in", "ind", "id", "idn", "ie", "irl", "il", "isr",
        "it", "ita", "jp", "jpn", "ke", "ken", "kr", "kor", "kw", "kwt",
        "lv", "lva", "lt", "ltu", "lu", "lux", "my", "mys", "mx", "mex",
        "ma", "mar", "nl", "nld", "nz", "nzl", "ng", "nga", "no", "nor",
        "om", "omn", "pk", "pak", "pe", "per", "ph", "phl", "pl", "pol",
        "pt", "prt", "qa", "qat", "ro", "rou", "ru", "rus", "sa", "sau",
        "sg", "sgp", "sk", "svk", "si", "svn", "za", "zaf", "es", "esp",
        "lk", "lka", "se", "swe", "ch", "che", "tw", "twn", "th", "tha",
        "tr", "tur", "ae", "are", "uae", "ua", "ukr", "gb", "gbr", "uk",
        "us", "usa", "uy", "ury", "vn", "vnm",
    }
)
_VALID_COUNTRY_TOKENS: frozenset[str] = frozenset(_COUNTRY_CANONICAL_NAMES) | _ISO_COUNTRY_TOKENS

_DASH_SPACE_RE = re.compile(r"[\u2013\u2014\s]+")
_MULTI_DASH_RE = re.compile(r"-{2,}")
_NON_ALPHA_RE = re.compile(r"[^a-z]+")
_SEP_PUNCT_RE = re.compile(r"[._-]+")
_SPACES_RE = re.compile(r"\s+")
_O_ZERO_RE = re.compile(r"([13469])o\b", re.I)
_EMAIL_AT_SPACE_RE = re.compile(r"\s*@\s*")
_EMAIL_DOT_SPACE_RE = re.compile(r"\s*\.\s*")
_ISO_CODE_2_3_RE = re.compile(r"[A-Za-z]{2,3}")
_ALPHA_PHRASE_RE = re.compile(r"[a-z\s.-]+")
_CAT_ALPHA_RE = re.compile(r"[a-z\s-]+")
_YMD_RE = re.compile(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})")
_DMY_RE = re.compile(r"(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})")
_ORDINAL_SUFFIX_RE = re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)\b", re.I)
_RATING_SUFFIX_RE = re.compile(r"(?:\s*(?:/\s*5|out\s+of\s+5|stars?))$", re.I)
_VENDOR_ID_PREFIX_RE = re.compile(r"^(?:#|id\s*)", re.I)
_QTY_UNIT_SUFFIX_RE = re.compile(r"\s*(?:units?|pcs?|pieces?|items?|nos?|qty|boxes?|packs?)$", re.I)
_CURRENCY_PREFIX_RE = re.compile(r"^(?:[$₹€£]|rs\.?|inr|usd)\s*", re.I)
_CURRENCY_SUFFIX_RE = re.compile(r"\s*(?:usd|inr|eur|each|per\s+unit)$", re.I)
_THOUSAND_COMMA_RE = re.compile(r"(?<=\d),(?=\d)")
_TRAIL_DOT_ZERO_RE = re.compile(r"\d+\.0+")
_WH_CODE_RE = re.compile(r"[a-z0-9]{1,4}(?:[-_][a-z0-9]+)+", re.I)
_DATE_FORMATS: tuple[str, ...] = (
    "%d %b %Y",
    "%d %B %Y",
    "%b %d %Y",
    "%B %d %Y",
    "%d-%b-%Y",
    "%d-%B-%Y",
    "%d-%b-%y",
    "%Y %b %d",
    "%Y %B %d",
)


def _normalize_code(val: str) -> str:
    cleaned = val.strip().strip("'\"").rstrip(",;")
    cleaned = _DASH_SPACE_RE.sub("-", cleaned)
    cleaned = _MULTI_DASH_RE.sub("-", cleaned).strip("-")
    return cleaned.upper()


def _normalize_status(val: str, table: str = "") -> str:
    cleaned = _NON_ALPHA_RE.sub(" ", val.lower()).strip()
    if not cleaned:
        return val.upper()
    compact = cleaned.replace(" ", "")

    table_aliases = _STATUS_ALIASES_BY_TABLE.get(table)
    if table_aliases:
        hit = table_aliases.get(cleaned) or table_aliases.get(compact)
        if hit:
            return hit
        close = difflib.get_close_matches(compact.upper(), _STATUS_ALLOWLIST[table], n=1, cutoff=0.6)
        return close[0] if close else val.upper()

    hit = _STATUS_ALIASES_ANY.get(cleaned) or _STATUS_ALIASES_ANY.get(compact)
    if hit:
        return hit
    all_statuses = (
        "CONFIRMED",
        "PENDING",
        "SHIPPED",
        "DELIVERED",
        "CANCELLED",
        "DRAFT",
        "APPROVED",
        "ORDERED",
        "RECEIVED",
    )
    close = difflib.get_close_matches(compact.upper(), all_statuses, n=1, cutoff=0.68)
    return close[0] if close else val.upper()


def _normalize_payment_terms(val: str) -> str:
    cleaned = _SEP_PUNCT_RE.sub(" ", val.lower()).strip()
    compact = _SPACES_RE.sub("", cleaned)
    if cleaned in _PAYMENT_TERM_ALIASES:
        return _PAYMENT_TERM_ALIASES[cleaned]
    if compact in _PAYMENT_TERM_ALIASES:
        return _PAYMENT_TERM_ALIASES[compact]

    fixed_o = _O_ZERO_RE.sub(r"\g<1>0", compact)
    m = _NET_DAY_RE.match(fixed_o)
    if m:
        return f"NET{m.group(1)}"

    candidates = ("NET15", "NET30", "NET45", "NET60", "NET90", "COD", "PREPAID")
    close = difflib.get_close_matches(fixed_o.upper(), candidates, n=1, cutoff=0.72)
    return close[0] if close else val.upper()


def _normalize_email(val: str) -> str:
    cleaned = val.strip().strip("'\"").rstrip(",;")
    cleaned = _EMAIL_AT_SPACE_RE.sub("@", cleaned)
    cleaned = _EMAIL_DOT_SPACE_RE.sub(".", cleaned).lower()
    if "@" not in cleaned:
        return cleaned
    local, domain = cleaned.rsplit("@", 1)
    domain = domain.rstrip(".")
    domain = _COMMON_EMAIL_DOMAINS.get(domain, domain)
    if domain.endswith(".con"):
        domain = f"{domain[:-4]}.com"
    return f"{local}@{domain}"


def _normalize_country(val: str) -> str:
    cleaned = _SPACES_RE.sub(" ", val.strip().strip("'\"").rstrip(",;"))
    lowered = cleaned.lower()
    if lowered in _COUNTRY_SYNONYMS:
        return _COUNTRY_SYNONYMS[lowered]
    if _ISO_CODE_2_3_RE.fullmatch(cleaned):
        return cleaned.upper()
    if lowered in _COUNTRY_CANONICAL_NAMES:
        return _COUNTRY_CANONICAL_NAMES[lowered]
    if len(lowered) >= 4 and _ALPHA_PHRASE_RE.fullmatch(lowered):
        close = difflib.get_close_matches(lowered, _COUNTRY_CANONICAL_NAMES.keys(), n=1, cutoff=0.80)
        if close:
            return _COUNTRY_CANONICAL_NAMES[close[0]]
    return cleaned


def _normalize_date(val: str) -> str:
    cleaned = _SPACES_RE.sub(" ", val.strip().strip("'\"").rstrip(",;."))
    lowered = cleaned.lower()
    if lowered in ("today", "tdy", "now", "current date"):
        return date.today().isoformat()
    if lowered in ("tomorrow", "tmrw", "tommorow", "tomorow"):
        return (date.today() + timedelta(days=1)).isoformat()
    if lowered in ("yesterday", "yday", "yestrday"):
        return (date.today() - timedelta(days=1)).isoformat()

    ymd_m = _YMD_RE.fullmatch(cleaned)
    if ymd_m:
        try:
            return date(int(ymd_m.group(1)), int(ymd_m.group(2)), int(ymd_m.group(3))).isoformat()
        except ValueError:
            return val.strip()

    dmy_m = _DMY_RE.fullmatch(cleaned)
    if dmy_m:
        p1, p2, yr = int(dmy_m.group(1)), int(dmy_m.group(2)), int(dmy_m.group(3))
        if yr < 100:
            yr += 2000
        month, day = (p1, p2) if (p2 > 12 and p1 <= 12) else (p2, p1)
        try:
            return date(yr, month, day).isoformat()
        except ValueError:
            return val.strip()

    no_ord = _ORDINAL_SUFFIX_RE.sub(r"\1", cleaned).replace(",", " ")
    no_ord = _SPACES_RE.sub(" ", no_ord).strip()
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(no_ord, fmt).date().isoformat()
        except ValueError:
            continue

    return val.strip()


def _normalize_numeric(column: str, val: str) -> str:
    cleaned = val.strip().strip("'\"").rstrip(",;")
    if column == "rating":
        cleaned = _RATING_SUFFIX_RE.sub("", cleaned).strip()
    elif column == "vendor_id":
        cleaned = _VENDOR_ID_PREFIX_RE.sub("", cleaned).strip()
    elif column in ("quantity", "quantity_on_hand", "reorder_level"):
        cleaned = _QTY_UNIT_SUFFIX_RE.sub("", cleaned).strip()
    elif column in _POSITIVE_DECIMAL_FIELDS:
        cleaned = _CURRENCY_PREFIX_RE.sub("", cleaned)
        cleaned = _CURRENCY_SUFFIX_RE.sub("", cleaned).strip()

    cleaned = _THOUSAND_COMMA_RE.sub("", cleaned)
    if column in _INT_FIELDS and _TRAIL_DOT_ZERO_RE.fullmatch(cleaned):
        cleaned = cleaned.split(".", 1)[0]
    return cleaned


def _normalize_category(val: str) -> str:
    cleaned = _SPACES_RE.sub(" ", val.strip().strip("'\"").rstrip(",;"))
    lowered = cleaned.lower()
    if lowered in _KNOWN_CATEGORIES:
        return _KNOWN_CATEGORIES[lowered]
    if len(lowered) >= 4 and _CAT_ALPHA_RE.fullmatch(lowered):
        close = difflib.get_close_matches(lowered, _KNOWN_CATEGORIES.keys(), n=1, cutoff=0.80)
        if close:
            return _KNOWN_CATEGORIES[close[0]]
    if cleaned == lowered:
        return cleaned.title()
    return cleaned[0].upper() + cleaned[1:] if cleaned[0].islower() else cleaned


def _normalize_name_or_location(column: str, val: str) -> str:
    cleaned = _SPACES_RE.sub(" ", val.strip().strip("'\"").rstrip(",;"))
    if column == "warehouse_location" and _WH_CODE_RE.fullmatch(cleaned):
        if len(cleaned) <= 10 and any(ch.isdigit() for ch in cleaned):
            return cleaned.upper()

    words = cleaned.split(" ")
    all_lower = cleaned == cleaned.lower()
    fixed_words: list[str] = []
    for idx, word in enumerate(words):
        typo_fix = _NAME_WORD_TYPOS.get(word.lower())
        if typo_fix:
            fixed_words.append(typo_fix)
        elif all_lower:
            fixed_words.append(word.title() if word.islower() else word)
        elif idx == 0 and word and word[0].islower():
            fixed_words.append(word[0].upper() + word[1:])
        else:
            fixed_words.append(word)
    result = " ".join(fixed_words)
    if result and result[0].islower():
        return result[0].upper() + result[1:]
    return result


def normalize_write_field_value(column: str, raw_value: str, table: str = "") -> str:
    """Autocorrect Copilot write fields while preserving invalid out-of-range inputs."""
    val = raw_value.strip()
    if not val:
        return val
    if column in _UPPERCASE_CODE_FIELDS:
        return _normalize_code(val)
    if column == "status":
        return _normalize_status(val, table=table)
    if column == "payment_terms":
        return _normalize_payment_terms(val)
    if column == "contact_email":
        return _normalize_email(val)
    if column == "country":
        return _normalize_country(val)
    if column in _DATE_FIELDS:
        return _normalize_date(val)
    if column in _INT_FIELDS or column in _POSITIVE_DECIMAL_FIELDS or column == "rating":
        return _normalize_numeric(column, val)
    if column == "category":
        return _normalize_category(val)
    if column in _CAPITALIZED_NAME_FIELDS:
        return _normalize_name_or_location(column, val)
    return val


def validate_write_field_value(table: str, column: str, raw_value: object) -> str | None:
    """Return a validation error message if `raw_value` violates domain or casing rules, else None."""
    if raw_value is None:
        return f"Column '{table}.{column}' must not be NULL."

    val = str(raw_value).strip()
    if not val:
        return f"Column '{table}.{column}' must not be empty."

    if column in _UPPERCASE_CODE_FIELDS:
        if val != val.upper():
            return f"{column} must be UPPERCASE (e.g. '{val.upper()}', got '{val}')."
        if not _CODE_RE.match(val):
            return (
                f"{column} must contain only uppercase letters, digits, '-' or '_' "
                f"(2-32 chars, got '{val}')."
            )
        return None

    if column == "payment_terms":
        if not _PAYMENT_TERMS_RE.match(val):
            return (
                f"payment_terms must be UPPERCASE one of NET15, NET30, NET45, NET60, NET90, "
                f"COD, PREPAID (got '{val}')."
            )
        if val != val.upper():
            return f"payment_terms must be UPPERCASE (e.g. '{val.upper()}', got '{val}')."
        return None

    if column == "status":
        allowed = _STATUS_ALLOWLIST.get(table)
        if allowed:
            upper = val.upper()
            if upper not in allowed:
                return f"status must be UPPERCASE one of {', '.join(allowed)} (got '{val}')."
            if val != upper:
                return f"status must be UPPERCASE (e.g. '{upper}', got '{val}')."
        elif val != val.upper():
            return f"status must be UPPERCASE (e.g. '{val.upper()}', got '{val}')."
        return None

    if column == "contact_email":
        if not _EMAIL_RE.match(val):
            return f"contact_email must be a valid email address (got '{val}')."
        if val != val.lower():
            return f"contact_email must be lowercase (e.g. '{val.lower()}', got '{val}')."
        return None

    if column == "country":
        normalized = _SPACES_RE.sub(" ", val.lower())
        if normalized not in _VALID_COUNTRY_TOKENS:
            return f"country '{val}' is not a recognized country."
        if _ISO_CODE_2_3_RE.fullmatch(val) and val != val.upper():
            return f"country code must be UPPERCASE (e.g. '{val.upper()}', got '{val}')."
        if not val[0].isupper():
            return f"country must start with an uppercase letter (got '{val}')."
        return None

    if column in _CAPITALIZED_NAME_FIELDS:
        if len(val) < 2:
            return f"{column} must be at least 2 characters (got '{val}')."
        if not (val[0].isupper() or val[0].isdigit()):
            return f"{column} must start with an uppercase letter or digit (got '{val}')."
        return None

    if column == "category":
        if len(val) < 2:
            return f"category must be at least 2 characters (got '{val}')."
        if not val[0].isupper():
            return f"category must start with an uppercase letter (got '{val}')."
        return None

    if column in ("order_date", "expected_date"):
        if not _DATE_RE.match(val):
            return f"{column} must be a valid YYYY-MM-DD date (got '{val}')."
        try:
            date.fromisoformat(val)
        except ValueError:
            return f"{column} is not a valid calendar date (got '{val}')."
        return None

    if column == "rating":
        num = _parse_finite_float(val)
        if num is None:
            return f"rating must be a valid number between 0 and 5 (got '{val}')."
        if num < 0 or num > 5:
            return f"rating must be between 0 and 5 (got '{val}')."
        return None

    if column == "vendor_id":
        num_f = _parse_finite_float(val)
        if num_f is None or not num_f.is_integer() or num_f < 1:
            return f"vendor_id must be a positive integer (got '{val}')."
        return None

    if column == "quantity":
        num_f = _parse_finite_float(val)
        if num_f is None or not num_f.is_integer():
            return f"quantity must be a positive integer (got '{val}')."
        if num_f <= 0:
            return f"quantity must be greater than 0 (got '{val}')."
        return None

    if column in _NON_NEGATIVE_INT_FIELDS:
        num_f = _parse_finite_float(val)
        if num_f is None or not num_f.is_integer():
            return f"{column} must be a non-negative integer (got '{val}')."
        if num_f < 0:
            return f"{column} cannot be negative (got '{val}')."
        return None

    if column in _POSITIVE_DECIMAL_FIELDS:
        num = _parse_finite_float(val)
        if num is None:
            return f"{column} must be a valid number greater than 0 (got '{val}')."
        if num <= 0:
            return f"{column} must be greater than 0 (got '{val}')."
        return None

    return None


def _parse_finite_float(val: str) -> float | None:
    if "_" in val:
        return None
    try:
        num = float(val)
    except ValueError:
        return None
    return num if math.isfinite(num) else None
