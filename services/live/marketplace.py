"""The marketplace purchase history query (service port 9 through the gateway).

Dash.MP.Core asks for the signed-in member's purchases with
POST /xbos/history.asmx/Query, a form body in the catalog query protocol: UserPuid, MachinePuid,
methodName=PurchaseHistory and Names/Values pairs (Locale, LegalLocale, Store, PageSize, PageNum,
OrderDirection, DetailView, MediaTypes...). Dash.MP.Core reads catalog and history answers with the
same query engine, whose strings are the catalog feed's: feed, entry, totalItems and numItems.
The catalog's own answer (catalog.xboxlive.com FindGames, still served) is an Atom feed in that
shape:

  <feed xmlns:live="http://www.live.com/marketplace" xmlns="http://www.w3.org/2005/Atom">
    <live:totalItems>N</live:totalItems><live:numItems>n</live:numItems>
    <title>FindGames Results</title><updated>...</updated><entry live:itemNum="1">...</entry>
  </feed>

The project's accounts have bought nothing, so the history is that feed with no entries. Any
other method is refused explicitly.
"""

from __future__ import annotations

import datetime
import urllib.parse

PATH = b"/xbos/history.asmx/Query"
PURCHASE_HISTORY = "PurchaseHistory"
# Account management asks which subscriptions are on sale (MachinePuid, UserPuid, QueryModifiers and
# Names/Values such as TitleId and PaymentType; no methodName). This service sells none.
OFFERS_PATH = b"/xbos/SubscriptionOfferEnumerate.asmx/Enumerate"
SUBSCRIPTION_OFFERS = "SubscriptionOfferEnumerate"


class MarketplaceError(ValueError):
    pass


def parse_query(body: bytes) -> tuple[str, dict[str, list[str]]]:
    """methodName and the Names/Values pairs of a catalog-protocol query."""
    try:
        fields = urllib.parse.parse_qsl(body.decode("ascii"), keep_blank_values=True, strict_parsing=True)
    except (UnicodeDecodeError, ValueError) as error:
        raise MarketplaceError(f"not a catalog query: {error}") from None
    method = [v for k, v in fields if k == "methodName"]
    if len(method) != 1:
        raise MarketplaceError("query needs exactly one methodName")
    names = [v for k, v in fields if k == "Names"]
    values = [v for k, v in fields if k == "Values"]
    if len(names) != len(values):
        raise MarketplaceError("unpaired Names and Values")
    parameters: dict[str, list[str]] = {}
    for name, value in zip(names, values):
        parameters.setdefault(name, []).append(value)
    return method[0], parameters


def empty_feed(method: str, now: datetime.datetime | None = None) -> bytes:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    when = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<feed xmlns:live="http://www.live.com/marketplace" xmlns="http://www.w3.org/2005/Atom">'
            '<live:totalItems>0</live:totalItems><live:numItems>0</live:numItems>'
            f'<title>{method} Results</title><updated>{when}</updated></feed>').encode("utf-8")


def subscription_offers(body: bytes, now: datetime.datetime | None = None) -> bytes:
    try:
        fields = dict(urllib.parse.parse_qsl(body.decode("ascii"), strict_parsing=True))
    except (UnicodeDecodeError, ValueError) as error:
        raise MarketplaceError(f"not an offer query: {error}") from None
    if "UserPuid" not in fields:
        raise MarketplaceError("offer query without a UserPuid")
    return empty_feed(SUBSCRIPTION_OFFERS, now)


def purchase_history(body: bytes, now: datetime.datetime | None = None) -> bytes:
    method, _ = parse_query(body)
    if method != PURCHASE_HISTORY:
        raise MarketplaceError(f"history method {method!r} not implemented")
    return empty_feed(PURCHASE_HISTORY, now)


def http_response(status: str, body: bytes) -> bytes:
    return (f"HTTP/1.0 {status}\r\nContent-Type: text/xml; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
