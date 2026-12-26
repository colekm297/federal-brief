"""Entity extraction, canonical display-name formatting, and word-boundary text matching.

Extracted from chat.py so entity/window parsing, display-name normalization,
and safe word-boundary keyword matching can be tested and reused cleanly without
dragging in the full Gemini agent or fallback router.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from . import answer_checks
from .registry import ALL_PERIODS, MONTH_NAMES, TIME_PERIODS
from .taxonomy import MAJOR_FUNCTIONS

DEPT_ALIASES: dict[str, str] = {
    "defense": "DOD", "dod": "DOD", "pentagon": "DOD", "army": "DOD", "navy": "DOD", "air force": "DOD",
    "veterans affairs": "VA", "va": "VA",
    "homeland security": "HS", "homeland": "HS", "dhs": "HS",
    "justice": "DJ", "doj": "DJ",
    "treasury": "TR",
    "health and human services": "HE", "health & human services": "HE", "hhs": "HE",
    "agriculture": "AG", "usda": "AG",
    "interior": "IN", "doi": "IN",
    "transportation": "TD", "dot": "TD",
    "social security": "SZ", "ssa": "SZ",
    "commerce": "CM",
    "nasa": "NN", "space agency": "NN", "national aeronautics and space administration": "NN",
    "energy": "DN", "doe": "DN",
    "environmental protection agency": "EP", "epa": "EP",
    "department of state": "ST", "state department": "ST",
    "labor": "DL", "dol": "DL",
    "general services administration": "GS", "gsa": "GS",
    "housing and urban development": "HU", "hud": "HU",
    "small business administration": "SB", "sba": "SB",
    "fdic": "FD",
    "smithsonian": "SM",
    "securities and exchange commission": "SE", "sec": "SE",
    "nuclear regulatory commission": "NU", "nrc": "NU",
    "national archives": "NQ", "nara": "NQ",
    "department of education": "ED",
    "office of personnel management": "OM",
    "usaid": "AM",
    "eeoc": "EE",
    "national science foundation": "NF", "nsf": "NF",
    "federal trade commission": "FT", "ftc": "FT",
    "nlrb": "NL",
    "omb": "BO",
}

BUREAU_ALIASES: dict[str, tuple[str, str]] = {
    "census": ("CM63", "U.S. Census Bureau"),
    "noaa": ("CM54", "NOAA"),
    "uspto": ("CM56", "Patent and Trademark Office"),
    "patent": ("CM56", "Patent and Trademark Office"),
    "nist": ("CM57", "NIST"),
    "irs": ("TR93", "Internal Revenue Service"),
    "fda": ("HE36", "Food and Drug Administration"),
    "nih": ("HE38", "National Institutes of Health"),
    "cdc": ("HE39", "Centers for Disease Control and Prevention"),
    "cms": ("HE70", "Centers for Medicare & Medicaid Services"),
    "forest service": ("AG11", "Forest Service"),
    "cbp": ("HSBD", "Customs and Border Protection"),
    "tsa": ("HSBC", "Transportation Security Administration"),
    "fema": ("HSCB", "FEMA"),
    "ice": ("HSBB", "ICE"),
    "cisa": ("HSCA", "CISA"),
    "uscis": ("HSAB", "USCIS"),
    "secret service": ("HSAD", "U.S. Secret Service"),
    "coast guard": ("HSAC", "U.S. Coast Guard"),
    "osha": ("DLSH", "OSHA"),
    "bls": ("DLLS", "Bureau of Labor Statistics"),
    "space force": ("AF4G", "U.S. Space Force"),
    "corps of engineers": ("ARCE", "U.S. Army Corps of Engineers"),
    "johnson space center": ("NN72", "Johnson Space Center"),
    "kennedy space center": ("NN76", "Kennedy Space Center"),
    "marshall space flight center": ("NN62", "Marshall Space Flight Center"),
    "goddard": ("NN51", "Goddard Space Flight Center"),
    "langley": ("NN23", "Langley Research Center"),
    "glenn research center": ("NN22", "Glenn Research Center"),
    "ames research center": ("NN21", "Ames Research Center"),
    "stennis": ("NN64", "Stennis Space Center"),
    "fbi": ("DJ02", "Federal Bureau of Investigation"),
    "bureau of prisons": ("DJ03", "Bureau of Prisons"),
    "bop": ("DJ03", "Bureau of Prisons"),
    "dea": ("DJ06", "Drug Enforcement Administration"),
    "marshals": ("DJ08", "U.S. Marshals Service"),
    "usms": ("DJ08", "U.S. Marshals Service"),
    "atf": ("DJ15", "Bureau of Alcohol, Tobacco, Firearms and Explosives"),
    "national park service": ("IN10", "National Park Service"),
    "nps": ("IN10", "National Park Service"),
    "fish and wildlife": ("IN15", "U.S. Fish and Wildlife Service"),
    "fws": ("IN15", "U.S. Fish and Wildlife Service"),
    "geological survey": ("IN08", "U.S. Geological Survey"),
    "usgs": ("IN08", "U.S. Geological Survey"),
    "bureau of land management": ("IN05", "Bureau of Land Management"),
    "blm": ("IN05", "Bureau of Land Management"),
    "bureau of reclamation": ("IN07", "Bureau of Reclamation"),
    "faa": ("TD03", "Federal Aviation Administration"),
    "federal aviation": ("TD03", "Federal Aviation Administration"),
    "fhwa": ("TD04", "Federal Highway Administration"),
    "ferc": ("DNFE", "Federal Energy Regulatory Commission"),
    "vha": ("VATA", "Veterans Health Administration"),
    "veterans health": ("VATA", "Veterans Health Administration"),
    "vba": ("VABA", "Veterans Benefits Administration"),
}

_ENTITY_ALIASES = answer_checks.entity_aliases(BUREAU_ALIASES)

FUNCTION_KEYWORDS: dict[str, str] = {
    "healthcare": "Healthcare & Clinical", "clinical": "Healthcare & Clinical", "medical": "Healthcare & Clinical",
    "science": "Science & Research", "research": "Science & Research", "scientist": "Science & Research",
    "engineering": "Engineering & Architecture", "engineer": "Engineering & Architecture",
    "data, math": "Data, Math & Information Technology", "data & math": "Data, Math & Information Technology",
    "data science": "Data, Math & Information Technology", "data scientist": "Data, Math & Information Technology",
    "data analyst": "Data, Math & Information Technology", "information technology": "Data, Math & Information Technology",
    "it staff": "Data, Math & Information Technology", "it roles": "Data, Math & Information Technology",
    "it workforce": "Data, Math & Information Technology", "it workers": "Data, Math & Information Technology",
    "it specialists": "Data, Math & Information Technology", "tech": "Data, Math & Information Technology",
    "software": "Data, Math & Information Technology", "cyber": "Data, Math & Information Technology",
    "legal": "Legal, Regulatory & Compliance", "regulatory": "Legal, Regulatory & Compliance", "attorney": "Legal, Regulatory & Compliance", "compliance": "Legal, Regulatory & Compliance",
    "law enforcement": "Safety, Security & Law Enforcement", "security": "Safety, Security & Law Enforcement", "safety": "Safety, Security & Law Enforcement", "fire": "Safety, Security & Law Enforcement",
    "finance": "Finance, Accounting & Economics", "accounting": "Finance, Accounting & Economics", "budget": "Finance, Accounting & Economics",
    "operations": "General Operations & Administration", "admin": "General Operations & Administration",
    "human resources": "Human Resources & Talent", "hr staff": "Human Resources & Talent", "hr roles": "Human Resources & Talent", "talent": "Human Resources & Talent",
    "supply chain": "Supply Chain, Logistics & Transportation", "logistics": "Supply Chain, Logistics & Transportation", "transportation": "Supply Chain, Logistics & Transportation",
    "communications": "Communications, Education & Public Affairs", "education": "Communications, Education & Public Affairs",
    "facilities": "Facilities, Maintenance & Skilled Trades", "maintenance": "Facilities, Maintenance & Skilled Trades", "trades": "Facilities, Maintenance & Skilled Trades",
}

# Uppercase acronyms that collide with common lowercase words (e.g. pronoun "it") — matched case-sensitively.
_CASE_SENSITIVE_FUNCTION_KEYWORDS: dict[str, str] = {
    "IT": "Data, Math & Information Technology",
    "HR": "Human Resources & Talent",
}

_UPPER_ACRO = {
    "noaa", "nist", "uspto", "cdc", "cms", "fda", "nih", "irs", "cbp", "tsa", "fema",
    "ice", "cisa", "uscis", "osha", "msha", "bls", "dod", "dhs", "hhs", "usda", "dha",
    "dla", "disa", "dtra", "dcma", "dcaa", "dfas", "deca", "t2com", "hrsa", "ihs", "fsis",
    "nrcs", "aphis", "ars", "usmc", "usaf", "usn", "usa", "sba", "epa", "nsa", "cia", "dia",
    "nasa", "va", "doj", "fbi", "dea", "atf", "bop", "usms", "faa", "fhwa", "fra", "fta",
    "ssa", "gsa", "hud", "fdic", "sec", "nrc", "nara", "nsf", "eeoc", "ftc", "nlrb", "omb",
    "usaid", "nps", "blm", "fws", "usgs", "ferc", "vha", "vba", "it", "hr", "ai", "stem",
    "ses", "gs", "rif", "drp", "opm", "fevs",
}
_LOWER_MINOR = {"of", "the", "and", "for", "in", "to", "on", "at", "by", "from", "with"}


@lru_cache(maxsize=1024)
def _word_re(term: str, allow_plural: bool = True) -> re.Pattern[str]:
    clean = term.strip().lower()
    if clean.endswith("*"):
        stem = clean[:-1]
        return re.compile(rf"\b{re.escape(stem)}\w*\b", re.IGNORECASE)
    suffix = "s?" if (allow_plural and clean.isalpha() and len(clean) >= 3 and not clean.endswith("s")) else ""
    return re.compile(rf"\b{re.escape(clean)}{suffix}\b", re.IGNORECASE)


def has_word(text: str, *terms: str, allow_plural: bool = True) -> bool:
    """Word-boundary matcher preventing substring collisions ('age' in 'percentage', 'rif' in 'tariff', 'ai' in 'explain').

    Pass a trailing '*' (e.g. 'diagnos*', 'restructur*') for explicit word-start stem matching.
    """
    return any(_word_re(t, allow_plural=allow_plural).search(text) is not None for t in terms if t)


def _short_name(name: str) -> str:
    s = str(name or "").strip()
    replacements = [
        ("DEPARTMENT OF THE ", ""),
        ("DEPARTMENT OF ", ""),
        ("U.S. ", ""),
        ("NATIONAL OCEANIC AND ATMOSPHERIC ADMINISTRATION", "NOAA"),
        ("NATIONAL INSTITUTE OF STANDARDS AND TECHNOLOGY", "NIST"),
        ("PATENT AND TRADEMARK OFFICE", "USPTO"),
        ("CENTERS FOR DISEASE CONTROL AND PREVENTION", "CDC"),
        ("CENTERS FOR MEDICARE & MEDICAID SERVICES", "CMS"),
        ("FOOD AND DRUG ADMINISTRATION", "FDA"),
        ("NATIONAL INSTITUTES OF HEALTH", "NIH"),
        ("INTERNAL REVENUE SERVICE", "IRS"),
        ("CUSTOMS AND BORDER PROTECTION", "CBP"),
        ("TRANSPORTATION SECURITY ADMINISTRATION", "TSA"),
        ("FEDERAL EMERGENCY MANAGEMENT AGENCY", "FEMA"),
        ("CITIZENSHIP AND IMMIGRATION SERVICES", "USCIS"),
        ("IMMIGRATION AND CUSTOMS ENFORCEMENT", "ICE"),
        ("CYBERSECURITY AND INFRASTRUCTURE SECURITY AGENCY", "CISA"),
        ("OCCUPATIONAL SAFETY AND HEALTH ADMINISTRATION", "OSHA"),
        ("MINE SAFETY AND HEALTH ADMINISTRATION", "MSHA"),
        ("BUREAU OF LABOR STATISTICS", "BLS"),
        ("HEALTH AND HUMAN SERVICES", "Health & Human Services"),
        ("HOMELAND SECURITY", "Homeland Security"),
        ("VETERANS AFFAIRS", "Veterans Affairs"),
        ("HOUSING AND URBAN DEVELOPMENT", "HUD"),
        ("SOCIAL SECURITY ADMINISTRATION", "Social Security Administration"),
        ("ENVIRONMENTAL PROTECTION AGENCY", "EPA"),
        ("GENERAL SERVICES ADMINISTRATION", "GSA"),
        ("SMALL BUSINESS ADMINISTRATION", "SBA"),
        ("FEDERAL DEPOSIT INSURANCE CORPORATION", "FDIC"),
        ("SECURITIES AND EXCHANGE COMMISSION", "SEC"),
        ("NATIONAL ARCHIVES AND RECORDS ADMINISTRATION", "National Archives"),
        ("NUCLEAR REGULATORY COMMISSION", "NRC"),
        ("FEDERAL BUREAU OF INVESTIGATION", "FBI"),
        ("DRUG ENFORCEMENT ADMINISTRATION", "DEA"),
        ("FEDERAL AVIATION ADMINISTRATION", "FAA"),
        ("NATIONAL AERONAUTICS AND SPACE ADMINISTRATION", "NASA"),
        ("HEADQUARTERS, NASA", "NASA Headquarters"),
        ("LYNDON B. JOHNSON SPACE CENTER", "Johnson Space Center"),
        ("JOHN F. KENNEDY SPACE CENTER", "Kennedy Space Center"),
        ("GEORGE C. MARSHALL SPACE FLIGHT CENTER", "Marshall Space Flight Center"),
        ("JOHN GLENN RESEARCH CENTER AT LEWIS FIELD", "Glenn Research Center"),
        ("NEIL A. ARMSTRONG FLIGHT RESEARCH CENTER", "Armstrong Flight Research Center"),
        ("JOHN C. STENNIS SPACE CENTER", "Stennis Space Center"),
    ]
    up = s.upper()
    for old, new in replacements:
        if up == old or up.startswith(old):
            s = new + (s[len(old):] if new == "" else "")
            up = s.upper()
    if len(s) == 2 and s.isalpha() and s.isupper():
        return s
    if s.isupper():
        tokens = s.split()
        fixed = []
        for idx, tok in enumerate(tokens):
            clean = re.sub(r"[^A-Za-z0-9]", "", tok).lower()
            if clean in _UPPER_ACRO:
                fixed.append(tok.upper())
            elif idx > 0 and clean in _LOWER_MINOR:
                fixed.append(tok.lower())
            else:
                fixed.append(tok.capitalize())
        s = " ".join(fixed)
    return s


def _fmt_int(v: Any) -> str:
    if v is None:
        return "suppressed"
    if isinstance(v, str):
        return v
    return f"{int(round(float(v))):,}"


def _fmt_num(v: Any, spec: str = ".1f", unit: str = "%") -> str:
    """Format a rate, or say it is suppressed instead of printing 0 or failing on None."""
    return "suppressed" if v is None else f"{v:{spec}}{unit}"


def _fmt_usd(v: Any) -> str:
    if v is None:
        return "Not reported"
    if isinstance(v, str):
        return v
    return f"${int(round(float(v))):,}"


_MONTH_NO = {name[:3].lower(): number for number, name in MONTH_NAMES.items()}
_MONTH_YEAR = re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? (20\d\d)\b")


def _typed_months(low: str) -> str | None:
    """Dates typed out: "since March 2026", "from October 2025 to March 2026", "in December 2025", "fiscal year 2026"."""
    first, last = ALL_PERIODS[1], ALL_PERIODS[-1]
    if re.search(r"\bthis year\b|\byear to date\b|\bso far (?:in )?(?:2026|this year)\b", low):
        return "2026ytd"
    if m := re.search(r"\b(?:fiscal year|fiscal|fy) ?'?(?:20)?(2[67])\b(?! ?q)", low):
        return f"20{int(m[1]) - 1}10-{last}" if m[1] == "26" else None
    low = re.sub(r"\b((?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*) (to|through|and|until|-) ((?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*) (20\d\d)\b", r"\1 \4 \2 \3 \4", low)
    said = [f"{year}{_MONTH_NO[month]}" for month, year in _MONTH_YEAR.findall(low)]
    if not said or any(not ALL_PERIODS[0] <= p <= last for p in said):
        return None
    if len(said) == 2 and re.search(r"\b(?:from|between|to|through)\b", low):
        a, b = sorted(said)
        a = max(a, first)
        return next((tp.id for tp in TIME_PERIODS if (tp.start_period, tp.end_period) == (a, b)), f"{a}-{b}")
    if len(said) == 1 and re.search(r"\bsince\b|\bafter\b", low):
        return f"{max(said[0], first)}-{last}"
    if len(said) == 1 and re.search(r"\b(?:in|during|for)\b", low) and said[0] >= first:
        return f"{said[0]}-{said[0]}"
    return None


def _extract_entities(text: str) -> dict[str, Any]:
    low = f" {text.lower()} "
    depts: list[str] = []
    for k, code in DEPT_ALIASES.items():
        if re.search(rf"\b{re.escape(k.strip())}\b", low) and code not in depts:
            depts.append(code)
    bureaus: list[str] = []
    for k, (code, _) in BUREAU_ALIASES.items():
        if re.search(rf"\b{re.escape(k)}\b", low) and code not in bureaus:
            bureaus.append(code)
    funcs: list[str] = []
    # An agency's own name is not a kind of work. "Homeland Security" used to count only its security jobs, 167,180 of 225,910 people.
    func_hay = low
    for k in sorted([*DEPT_ALIASES, *BUREAU_ALIASES], key=len, reverse=True):
        func_hay = re.sub(rf"\b{re.escape(k)}\b", " ", func_hay)
    for k, fn in sorted(FUNCTION_KEYWORDS.items(), key=lambda kv: -len(kv[0])):
        pat = rf"\b{re.escape(k.strip())}\b"
        if re.search(pat, func_hay):
            if fn not in funcs:
                funcs.append(fn)
            func_hay = re.sub(pat, " ", func_hay)
    for k, fn in _CASE_SENSITIVE_FUNCTION_KEYWORDS.items():
        if re.search(rf"\b{re.escape(k)}\b", text) and fn not in funcs:
            funcs.append(fn)

    window = "13m"
    window_explicit = False
    is_full_span_phrase = ("august 2025" in low or "aug 2025" in low) and ("september 2026" in low or "sep 2026" in low)
    if is_full_span_phrase:
        window = "13m"
        window_explicit = True
    else:
        period_text = " ".join(low.replace("’", "'").split())
        for tp in TIME_PERIODS:
            terms = (tp.ui_label, tp.short_label, *tp.phrases)
            for term in terms:
                if not term:
                    continue
                phrase = re.escape(term.lower())
                if term.endswith("month"):
                    phrase += "s?"
                if re.fullmatch(r"\d+m", term.lower()):
                    # Do not interpret $1M or 1M employees as a time period.
                    phrase += r"(?!\s+(?:employees|workers|people|dollars)\b)"
                if re.search(r"(?<![\w$.])" + phrase + r"(?!\w)", period_text):
                    window = tp.id
                    window_explicit = True
                    break
            if window_explicit:
                break
        if not window_explicit and (typed := _typed_months(period_text)):
            window, window_explicit = typed, True
        if not window_explicit and any(p in low for p in ("sep 2026", "september 2026")) and not any(p in low for p in ("since ", "from ", "through ")):
            window = "1m"
            window_explicit = True

    return {
        "departments": depts,
        "sub_agencies": bureaus,
        "functions": funcs,
        "window": window,
        "window_explicit": window_explicit,
    }


def _normalize_major_function(val: str) -> str:
    raw = str(val or "").strip()
    if raw in MAJOR_FUNCTIONS:
        return raw
    norm = re.sub(r"[^a-z0-9]+", "", raw.lower())
    for fn in MAJOR_FUNCTIONS:
        if re.sub(r"[^a-z0-9]+", "", fn.lower()) == norm:
            return fn
    if raw.lower() in ("it", "data", "data & it", "data and it"):
        return "Data, Math & Information Technology"
    if raw.lower() == "hr":
        return "Human Resources & Talent"
    low = f" {raw.lower()} "
    for kw, fn in sorted(FUNCTION_KEYWORDS.items(), key=lambda kv: -len(kv[0])):
        if re.search(rf"\b{re.escape(kw.strip())}\b", low):
            return fn
    for kw, fn in _CASE_SENSITIVE_FUNCTION_KEYWORDS.items():
        if re.search(rf"\b{re.escape(kw)}\b", raw):
            return fn
    return raw
