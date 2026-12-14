"""Domain and case-sensitivity validation for ERP write fields across all 4 tables."""
from __future__ import annotations

import re
from datetime import date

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
_UPPERCASE_ENUM_OR_CODE_FIELDS: frozenset[str] = frozenset(
    {"vendor_code", "order_number", "po_number", "sku", "payment_terms", "status"}
)

_STATUS_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "sales_orders": ("PENDING", "CONFIRMED", "SHIPPED", "DELIVERED", "CANCELLED"),
    "purchase_orders": ("DRAFT", "APPROVED", "ORDERED", "RECEIVED", "CANCELLED"),
}

_PAYMENT_TERMS_RE = re.compile(r"^(NET-?(15|30|45|60|90)|COD|PREPAID)$", re.I)
_CODE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,31}$")
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_VALID_COUNTRY_TOKENS: frozenset[str] = frozenset(
    {
        "af", "afg", "afghanistan",
        "al", "alb", "albania",
        "dz", "dza", "algeria",
        "ar", "arg", "argentina",
        "au", "aus", "australia",
        "at", "aut", "austria",
        "bd", "bgd", "bangladesh",
        "be", "bel", "belgium",
        "br", "bra", "brazil",
        "bg", "bgr", "bulgaria",
        "ca", "can", "canada",
        "cl", "chl", "chile",
        "cn", "chn", "china",
        "co", "col", "colombia",
        "hr", "hrv", "croatia",
        "cz", "cze", "czechia", "czech republic",
        "dk", "dnk", "denmark",
        "eg", "egy", "egypt",
        "ee", "est", "estonia",
        "fi", "fin", "finland",
        "fr", "fra", "france",
        "de", "deu", "ger", "germany",
        "gr", "grc", "greece",
        "hk", "hkg", "hong kong",
        "hu", "hun", "hungary",
        "is", "isl", "iceland",
        "in", "ind", "india",
        "id", "idn", "indonesia",
        "ie", "irl", "ireland",
        "il", "isr", "israel",
        "it", "ita", "italy",
        "jp", "jpn", "japan",
        "ke", "ken", "kenya",
        "kr", "kor", "south korea",
        "kw", "kwt", "kuwait",
        "lv", "lva", "latvia",
        "lt", "ltu", "lithuania",
        "lu", "lux", "luxembourg",
        "my", "mys", "malaysia",
        "mx", "mex", "mexico",
        "ma", "mar", "morocco",
        "nl", "nld", "netherlands",
        "nz", "nzl", "new zealand",
        "ng", "nga", "nigeria",
        "no", "nor", "norway",
        "om", "omn", "oman",
        "pk", "pak", "pakistan",
        "pe", "per", "peru",
        "ph", "phl", "philippines",
        "pl", "pol", "poland",
        "pt", "prt", "portugal",
        "qa", "qat", "qatar",
        "ro", "rou", "romania",
        "ru", "rus", "russia",
        "sa", "sau", "saudi arabia",
        "sg", "sgp", "singapore",
        "sk", "svk", "slovakia",
        "si", "svn", "slovenia",
        "za", "zaf", "south africa",
        "es", "esp", "spain",
        "lk", "lka", "sri lanka",
        "se", "swe", "sweden",
        "ch", "che", "switzerland",
        "tw", "twn", "taiwan",
        "th", "tha", "thailand",
        "tr", "tur", "turkey", "turkiye",
        "ae", "are", "uae", "united arab emirates",
        "ua", "ukr", "ukraine",
        "gb", "gbr", "uk", "united kingdom",
        "us", "usa", "united states", "united states of america",
        "uy", "ury", "uruguay",
        "vn", "vnm", "vietnam",
    }
)


def normalize_write_field_value(column: str, raw_value: str) -> str:
    """Normalize valid casing for Copilot-extracted write fields while preserving invalid values."""
    val = raw_value.strip()
    if not val:
        return val
    if column in _UPPERCASE_ENUM_OR_CODE_FIELDS:
        return val.upper()
    if column == "contact_email":
        return val.lower()
    if column == "country":
        if re.fullmatch(r"[A-Za-z]{2,3}", val):
            return val.upper()
        if val.lower() in _VALID_COUNTRY_TOKENS and not val[0].isupper():
            return val[0].upper() + val[1:]
        return val
    if column in _CAPITALIZED_NAME_FIELDS or column == "category":
        if val == val.lower():
            return val.title()
        if val[0].islower():
            return val[0].upper() + val[1:]
        return val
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
        normalized = re.sub(r"\s+", " ", val.lower())
        if normalized not in _VALID_COUNTRY_TOKENS:
            return f"country '{val}' is not a recognized country."
        if re.fullmatch(r"[A-Za-z]{2,3}", val) and val != val.upper():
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
        try:
            num = float(val)
        except ValueError:
            return f"rating must be a valid number between 0 and 5 (got '{val}')."
        if num < 0 or num > 5:
            return f"rating must be between 0 and 5 (got '{val}')."
        return None

    if column == "vendor_id":
        try:
            num_f = float(val)
        except ValueError:
            return f"vendor_id must be a positive integer (got '{val}')."
        if not num_f.is_integer() or num_f < 1:
            return f"vendor_id must be a positive integer (got '{val}')."
        return None

    if column == "quantity":
        try:
            num_f = float(val)
        except ValueError:
            return f"quantity must be a positive integer (got '{val}')."
        if not num_f.is_integer() or num_f <= 0:
            return f"quantity must be greater than 0 (got '{val}')."
        return None

    if column in _NON_NEGATIVE_INT_FIELDS:
        try:
            num_f = float(val)
        except ValueError:
            return f"{column} must be a non-negative integer (got '{val}')."
        if not num_f.is_integer() or num_f < 0:
            return f"{column} cannot be negative (got '{val}')."
        return None

    if column in _POSITIVE_DECIMAL_FIELDS:
        try:
            num = float(val)
        except ValueError:
            return f"{column} must be a valid number greater than 0 (got '{val}')."
        if num <= 0:
            return f"{column} must be greater than 0 (got '{val}')."
        return None

    return None
