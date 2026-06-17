import os
import time
import random
import requests
from typing import Optional
from urllib.parse import urlparse as _urlparse

import re as _re

# ---------------------------------------------------------------------------
# Layer 1: Exact / suffix domain blocklist
# ---------------------------------------------------------------------------
_AGGREGATOR_DOMAINS = [
    # Directories & review platforms
    "yelp.com", "yellowpages.com", "tripadvisor.com", "trustpilot.com",
    "glassdoor.com", "indeed.com", "zomato.com", "justdial.com",
    "foursquare.com", "angi.com", "thumbtack.com", "houzz.com",
    "bbb.org", "manta.com", "superpages.com", "citysearch.com",
    "yp.com", "dexknows.com", "whitepages.com", "411.com",
    "wheree.com", "kompass.com", "cylex.com", "hotfrog.com",
    "brownbook.net", "n49.com", "tupalo.com", "yalwa.com",
    "showmelocal.com", "merchantcircle.com", "ezlocal.com",
    "locanto.com", "finda.com", "localstore.com", "bizify.com",
    "traveloka.com", "booking.com", "expedia.com", "hotels.com",
    "airbnb.com", "vrbo.com",
    # Food guide / awards / recommendation sites
    "agfg.com.au", "bestrestaurants.com.au", "theworlds50best.com",
    "worlds50best.com", "50bestrestaurants.com", "goodfood.com.au",
    "smh.com.au", "theage.com.au", "timeout.com", "thrillist.com",
    "nymag.com", "grubstreet.com", "eatingwell.com", "delish.com",
    "foodandwine.com", "taste.com.au", "taste.com",
    "australianfoodguide.com", "australian-food-guide.com",
    "urbanspoon.com", "zenchef.com", "dimmi.com.au", "quandoo.com",
    "restaurantaustralia.com", "menulog.com.au",
    # Search engines & maps
    "google.com", "bing.com", "yahoo.com", "duckduckgo.com",
    "maps.google.com", "maps.apple.com",
    # Social media & forums
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "linkedin.com", "pinterest.com", "tiktok.com", "snapchat.com",
    "threads.net", "reddit.com", "quora.com",
    "community.ricksteves.com", "ricksteves.com",
    "tripadvisor.com", "fodors.com", "lonelyplanet.com",
    "frommers.com", "roughguides.com",
    # Video platforms
    "youtube.com", "vimeo.com", "dailymotion.com", "twitch.tv",
    # E-commerce marketplaces
    "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr",
    "ebay.com", "etsy.com", "walmart.com", "target.com",
    # News & media outlets
    "nytimes.com", "washingtonpost.com", "theguardian.com", "bbc.com",
    "bbc.co.uk", "cnn.com", "foxnews.com", "nbcnews.com", "abcnews.go.com",
    "cbsnews.com", "usatoday.com", "npr.org", "reuters.com", "apnews.com",
    "bloomberg.com", "businessinsider.com", "forbes.com", "fortune.com",
    "wsj.com", "ft.com", "economist.com", "time.com", "newsweek.com",
    "theatlantic.com", "newyorker.com", "slate.com", "salon.com",
    "huffpost.com", "buzzfeed.com", "vice.com", "vox.com",
    "dailymail.co.uk", "thesun.co.uk", "telegraph.co.uk", "mirror.co.uk",
    "independent.co.uk", "express.co.uk",
    # Food & lifestyle media
    "eater.com", "michelin.com", "michelinguide.com", "zagat.com",
    "seriouseats.com", "epicurious.com", "allrecipes.com", "foodnetwork.com",
    "bonappetit.com", "tastingtable.com", "infatuation.com",
    "resy.com", "opentable.com", "grubhub.com", "doordash.com",
    "ubereats.com", "seamless.com", "postmates.com",
    # Reference / encyclopedias
    "wikipedia.org", "britannica.com", "wikihow.com",
    # Healthcare booking platforms / "find a provider" portals (industry-
    # agnostic concept — these aggregate many practitioners, not one business)
    "healthengine.com.au", "hotdoc.com.au", "zocdoc.com",
    # Professional / industry associations and their consumer-facing arms —
    # represent an entire profession, not a single business
    "ada.org.au", "teeth.org.au",
    # Blogs & content farms
    "medium.com", "substack.com", "blogspot.com", "wordpress.com",
    "wix.com", "squarespace.com", "weebly.com",
    # Personal pages / celebrities
    "imdb.com", "biography.com",
    # Lifestyle / parenting "best-of" blogs (regional examples — add more
    # specific repeat offenders here as you spot them, since these blogs
    # rarely follow a predictable naming pattern)
    "sassymamahk.com",
]

# ---------------------------------------------------------------------------
# Layer 1b: Government / regulatory-authority domains, any country.
# Replaces a literal ".gov" / "gov.uk" blocklist entry that never actually
# matched anything (see is_aggregator notes below) and only covered the UK.
# This regex catches official registration boards regardless of country
# TLD, e.g. dentalboard.gov.au, fda.gov, gov.uk, health.gov.nz.
# ---------------------------------------------------------------------------
_GOV_DOMAIN_RE = _re.compile(r"(^|\.)gov(\.[a-z]{2,3})?$", _re.I)

# ---------------------------------------------------------------------------
# Layer 2: Domain keyword patterns — catch lookalike aggregators by name
# e.g. "bestrestaurants.com.au", "top10restaurants.net", "worlds50best.com"
# ---------------------------------------------------------------------------
_AGGREGATOR_DOMAIN_KEYWORDS = _re.compile(
    r"""
    best[-.]?restaurants? |
    top[-.]?\d*[-.]?restaurants? |
    worlds?\d*best |
    \d+best |
    best[-.]?cafes? |
    best[-.]?bars? |
    best[-.]?eateries |
    restaurant[-.]?guide |
    dining[-.]?guide |
    food[-.]?guide |
    restaurant[-.]?awards? |
    restaurant[-.]?discovery |
    restaurant[-.]?finder |
    restaurant[-.]?directory |
    restaurant[-.]?recommendations? |
    places[-.]?to[-.]?eat |
    where[-.]?to[-.]?eat |
    eat[-.]?out |
    local[-.]?eats |
    australian[-.]?food[-.]?guide |
    good[-.]?food[-.]?guide |
    travel[-.]?forum |
    travel[-.]?guide |
    trip[-.]?advisor |
    holiday[-.]?guide
    """,
    _re.I | _re.VERBOSE,
)

# ---------------------------------------------------------------------------
# Shared business-category nouns, used by several layers below so a single
# list covers every profession/industry instead of hardcoding "restaurant".
# ---------------------------------------------------------------------------
_BUSINESS_NOUNS = [
    "dentist", "doctor", "physician", "lawyer", "attorney", "nurse",
    "practitioner", "professional", "specialist", "expert", "consultant",
    "restaurant", "cafe", "bar", "salon", "spa", "hospital", "clinic",
    "hotel", "shop", "store", "service", "provider", "agency", "firm",
]
_BUSINESS_NOUN_ALT = "|".join(_BUSINESS_NOUNS)

# ---------------------------------------------------------------------------
# Layer 2b: Generalized "ranking word + category" domain pattern, e.g.
# "australiastopdentists.com.au", "bestlawyers.com", "top10clinics.net".
# This deliberately has NO \b word boundaries: real-world listicle domains
# are usually a single concatenated word with no separators ("topdentists"),
# so a \b-bounded match would never find "dentists" mid-string.
# ---------------------------------------------------------------------------
_LISTICLE_DOMAIN_RE = _re.compile(
    rf"(?:top\d*|best|\d+\s*best)[-_.]?(?:{_BUSINESS_NOUN_ALT})s?",
    _re.I,
)

# ---------------------------------------------------------------------------
# Layer 3: URL path patterns that indicate list/media/forum content
# ---------------------------------------------------------------------------
_AGGREGATOR_PATH_PATTERNS = _re.compile(
    r"""
    /best[-_] |          # /best-restaurants, /best_cafes
    /top[-_]\d+ |        # /top-10, /top_5
    /top[-_][a-z] |      # /top-restaurants
    /\d+[-_]best |       # /10-best
    /recommendations? |
    /restaurant[-_]guide |
    /dining[-_]guide |
    /food[-_]guide |
    /where[-_]to[-_]eat |
    /places[-_]to[-_]eat |
    /discovery/ |
    /sitemap |           # sitemap pages (not a business page)
    /travel[-_]forum |
    /forum/ |
    /community/ |
    /blog/ |
    /news/ |
    /article/ |
    /magazine/ |
    /guide/ |
    /ranking |
    /awards? |
    /review |
    /list/ |             # directory "list" pages, e.g. /en/list/index.html
    /listing/ |
    /directory/ |
    /register/ |
    /registry/ |
    /members?[-_]directory |
    /find[-_]an?[-_]\w+ | # /find-a-dentist, /find_a_lawyer — "find a provider" portal
    /search/             # /search/dentistry — category browse page, not one business
    """,
    _re.I | _re.VERBOSE,
)

# ---------------------------------------------------------------------------
# Layer 4: Generic directory-listing URL patterns (category/geo codes)
# e.g. wheree.com: /Pizza-c68-g0166-Pakistan
# ---------------------------------------------------------------------------
_DIRECTORY_PATH_RE = _re.compile(r"-c\d+-g\d+", _re.I)

# ---------------------------------------------------------------------------
# Layer 5: Multi-category signal — a single business doesn't usually use
# *two or more different* plural category words in its own URL slug or
# title (e.g. "...-dental-clinics-family-dentists..." or "Dental Clinics &
# Family Dentists"). A roundup/listicle covering many businesses does.
# This is industry-agnostic and works for restaurants, lawyers, salons, etc.
# ---------------------------------------------------------------------------
_MULTI_CATEGORY_WORDS = [
    "clinics", "dentists", "doctors", "lawyers", "attorneys",
    "restaurants", "cafes", "bars", "salons", "spas", "hospitals",
    "schools", "hotels", "shops", "stores", "services", "providers",
    "specialists", "professionals", "practitioners", "experts",
    "consultants", "agencies", "firms", "centers", "centres",
]
_MULTI_CATEGORY_RE = _re.compile(
    r"\b(" + "|".join(_MULTI_CATEGORY_WORDS) + r")\b", _re.I
)


def _has_multiple_categories(text: str) -> bool:
    """True if 2+ distinct plural business-category words appear together.

    This is a listicle/roundup signal: a real business's own URL or title
    almost never names two different plural categories at once.
    """
    if not text:
        return False
    matches = {m.lower() for m in _MULTI_CATEGORY_RE.findall(text)}
    return len(matches) >= 2


# ---------------------------------------------------------------------------
# Layer 6: Title/snippet text signals — catches listicles and official
# registries/councils that don't reveal themselves through the domain name
# or URL path alone (e.g. "List of Registered Dentists - The Dental Council
# of Hong Kong" on a domain like dchk.org.hk gives no clue in the URL).
# ---------------------------------------------------------------------------
_LISTICLE_TEXT_RE = _re.compile(
    r"""
    ^\s*\d+\s*(best|top|great|amazing)\b |   # "16 Best Dental Clinics..."
    \b(best|top)\s*\d+\b |                    # "Top 10 ..."
    \blist\s+of\b |                           # "List of Registered Dentists"
    \b(our|editor.?s?)\s*(pick|picks|round.?up)\b |
    \bcompiled\s+(a\s+)?list\b
    """,
    _re.I | _re.VERBOSE,
)

_REGULATORY_BODY_TEXT_RE = _re.compile(
    rf"""
    \bcouncil\b |
    \bstatutory\s+board\b |
    \bregulatory\s+(body|authority)\b |
    \bprofessional\s+body\b |
    \blicensing\s+(board|authority)\b |
    \bregist(ered|ry|ration)\b[^.]{{0,30}}\b(dentist|doctor|lawyer|nurse|practitioner|professional)s? |
    \b(dentist|doctor|lawyer|nurse|practitioner|professional)s?\b[^.]{{0,30}}\bregist(ered|ry|ration)\b |
    \b({_BUSINESS_NOUN_ALT})s?\s+association\b |        # "Dental Association"
    \bassociation\s+of\s+({_BUSINESS_NOUN_ALT})s?\b |    # "Association of Dentists"
    \bfind\s+an?\s+({_BUSINESS_NOUN_ALT})\b              # "Find a Dentist" portal phrasing
    """,
    _re.I | _re.VERBOSE,
)


def is_aggregator(url: str, title: str = "", snippet: str = "") -> bool:
    """
    Return True if the URL is an aggregator, media, directory, forum,
    listicle, official registry/council, or any non-business page that
    should be filtered out.

    `title` and `snippet` are optional — passing the search result's title
    and snippet lets this catch listicles and registries that don't reveal
    themselves in the URL itself (the title/snippet checks are skipped if
    not provided).
    """
    if not url:
        return True
    try:
        parsed = _urlparse(url)
        netloc = parsed.netloc.lower().replace("www.", "")
        path = parsed.path.lower()
        full_url_lc = url.lower()

        # Layer 1: exact domain blocklist
        if any(netloc == agg or netloc.endswith("." + agg) for agg in _AGGREGATOR_DOMAINS):
            return True

        # Layer 1b: government / regulatory-authority domain, any country
        if _GOV_DOMAIN_RE.search(netloc):
            return True

        # Layer 2: domain name contains aggregator keywords
        if _AGGREGATOR_DOMAIN_KEYWORDS.search(netloc):
            return True

        # Layer 2b: domain name is a "ranking word + category" listicle,
        # for any profession/industry (not just restaurants)
        if _LISTICLE_DOMAIN_RE.search(netloc):
            return True

        # Layer 3: URL path signals a list/media/forum page
        if _AGGREGATOR_PATH_PATTERNS.search(path):
            return True

        # Layer 4: generic directory geo/category code in path
        if _DIRECTORY_PATH_RE.search(full_url_lc):
            return True

        # Layer 5: URL slug names 2+ different business categories
        # (a strong listicle/roundup signal, e.g. "...-dental-clinics-family-dentists...")
        if _has_multiple_categories(path.replace("-", " ").replace("_", " ")):
            return True

        # Layer 6: title/snippet text signals (listicles + regulatory bodies)
        combined_text = f"{title} {snippet}".strip()
        if combined_text:
            if _LISTICLE_TEXT_RE.search(combined_text):
                return True
            if _REGULATORY_BODY_TEXT_RE.search(combined_text):
                return True
            if _has_multiple_categories(combined_text):
                return True

        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# User-agent pool
# ---------------------------------------------------------------------------
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 OPR/108.0.0.0",
]

SERPER_API_KEY = "ed92cd653e12f00849abbdedd5dd835efa952391"
SERPER_URL = "https://google.serper.dev/search"


def _random_delay():
    """Sleep for a random 2–5 second delay."""
    time.sleep(random.uniform(2, 5))


def _get_proxies() -> Optional[dict]:
    """Return proxy config from env var PROXY_URL, or None."""
    proxy_url = os.environ.get("PROXY_URL")
    if proxy_url:
        return {"http": proxy_url, "https": proxy_url}
    return None


def _rotate_headers() -> dict:
    """Return headers with a randomly chosen user-agent."""
    return {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
    }


# ---------------------------------------------------------------------------
# Primary: Serper
# ---------------------------------------------------------------------------
def search_serper(industry: str, area: str, max_results: int = 20) -> list[dict]:
    """Query Serper (Google) and return list of business dicts."""
    query = f"{industry} in {area}"
    payload = {"q": query, "num": min(max_results, 100)}
    headers = {
        "X-API-KEY": SERPER_API_KEY,
        "Content-Type": "application/json",
    }
    proxies = _get_proxies()

    response = requests.post(
        SERPER_URL,
        json=payload,
        headers=headers,
        proxies=proxies,
        timeout=15,
    )
    response.raise_for_status()
    data = response.json()

    results = []

    # Organic results
    for item in data.get("organic", [])[:max_results]:
        results.append(
            {
                "business_name": item.get("title", "").strip(),
                "source_url": item.get("link", "").strip(),
                "snippet": item.get("snippet", "").strip(),
                "source": "Google (Serper)",
            }
        )

    # Knowledge graph if present
    kg = data.get("knowledgeGraph", {})
    if kg and len(results) < max_results:
        results.insert(
            0,
            {
                "business_name": kg.get("title", "").strip(),
                "source_url": kg.get("website", "").strip(),
                "snippet": kg.get("description", "").strip(),
                "source": "Google Knowledge Graph",
            },
        )

    return results[:max_results]


# ---------------------------------------------------------------------------
# Fallback 1: Bing
# ---------------------------------------------------------------------------
def search_bing(industry: str, area: str, max_results: int = 20) -> list[dict]:
    """Scrape Bing search results as a fallback."""
    query = f"{industry} in {area}"
    url = "https://www.bing.com/search"
    params = {"q": query, "count": max_results}
    proxies = _get_proxies()

    _random_delay()
    response = requests.get(
        url,
        params=params,
        headers=_rotate_headers(),
        proxies=proxies,
        timeout=15,
    )
    response.raise_for_status()

    from html.parser import HTMLParser

    class BingParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.results = []
            self._in_title = False
            self._in_snippet = False
            self._current = {}
            self._depth = 0

        def handle_starttag(self, tag, attrs):
            attrs_dict = dict(attrs)
            cls = attrs_dict.get("class", "")
            if tag == "li" and "b_algo" in cls:
                self._current = {}
            if tag == "a" and self._current is not None and "href" in attrs_dict:
                href = attrs_dict["href"]
                if href.startswith("http") and "business_name" not in self._current:
                    self._current["source_url"] = href
                    self._in_title = True
            if tag in ("p", "div") and "b_caption" in cls:
                self._in_snippet = True

        def handle_endtag(self, tag):
            if tag == "a":
                self._in_title = False
            if tag in ("p", "div"):
                self._in_snippet = False
            if tag == "li" and self._current.get("source_url"):
                self.results.append(self._current)
                self._current = {}

        def handle_data(self, data):
            data = data.strip()
            if not data:
                return
            if self._in_title and "business_name" not in self._current:
                self._current["business_name"] = data
            if self._in_snippet and "snippet" not in self._current:
                self._current["snippet"] = data

    parser = BingParser()
    parser.feed(response.text)

    results = []
    for item in parser.results[:max_results]:
        results.append(
            {
                "business_name": item.get("business_name", "Unknown"),
                "source_url": item.get("source_url", ""),
                "snippet": item.get("snippet", ""),
                "source": "Bing",
            }
        )
    return results


# ---------------------------------------------------------------------------
# Fallback 2: DuckDuckGo
# ---------------------------------------------------------------------------
def search_duckduckgo(industry: str, area: str, max_results: int = 20) -> list[dict]:
    """Use DuckDuckGo instant-answer API as second fallback."""
    query = f"{industry} in {area}"
    url = "https://api.duckduckgo.com/"
    params = {
        "q": query,
        "format": "json",
        "no_html": "1",
        "skip_disambig": "1",
    }
    proxies = _get_proxies()

    _random_delay()
    response = requests.get(
        url,
        params=params,
        headers=_rotate_headers(),
        proxies=proxies,
        timeout=15,
    )
    response.raise_for_status()
    data = response.json()

    results = []

    # RelatedTopics
    for topic in data.get("RelatedTopics", [])[:max_results]:
        if isinstance(topic, dict) and "Text" in topic:
            first_url = topic.get("FirstURL", "")
            text = topic.get("Text", "")
            name = text.split(" - ")[0] if " - " in text else text[:60]
            results.append(
                {
                    "business_name": name.strip(),
                    "source_url": first_url,
                    "snippet": text.strip(),
                    "source": "DuckDuckGo",
                }
            )

    # Abstract as top result
    if data.get("AbstractURL") and len(results) < max_results:
        results.insert(
            0,
            {
                "business_name": data.get("Heading", query),
                "source_url": data.get("AbstractURL", ""),
                "snippet": data.get("AbstractText", ""),
                "source": "DuckDuckGo Abstract",
            },
        )

    return results[:max_results]


def _filter_business_only(results: list[dict], max_results: int) -> list[dict]:
    """Remove aggregator / non-business URLs and trim to max_results."""
    filtered = [
        r for r in results
        if r.get("source_url")
        and not is_aggregator(
            r["source_url"], r.get("business_name", ""), r.get("snippet", "")
        )
    ]
    return filtered[:max_results]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def search(
    industry: str,
    area: str,
    max_results: int = 20,
    progress_callback=None,
) -> tuple[list[dict], str]:
    """
    Search for businesses matching `industry` in `area`.

    Returns (results, engine_used) where results is a list of dicts:
        {business_name, source_url, snippet, source}
    """
    # Fetch a larger buffer so enough results survive after filtering aggregators.
    BUFFER_MULTIPLIER = 5
    fetch_count = min(max_results * BUFFER_MULTIPLIER, 100)

    if progress_callback:
        progress_callback("🔍 Querying Serper (Google)…")

    try:
        results = search_serper(industry, area, fetch_count)
        results = _filter_business_only(results, max_results)
        if results:
            return results, "Google via Serper"
    except Exception as e:
        if progress_callback:
            progress_callback(f"⚠️ Serper failed. Trying Bing…")

    try:
        results = search_bing(industry, area, fetch_count)
        results = _filter_business_only(results, max_results)
        if results:
            return results, "Bing (fallback)"
    except Exception as e:
        if progress_callback:
            progress_callback(f"⚠️ Bing also failed. No results found.")

    return [], "None"