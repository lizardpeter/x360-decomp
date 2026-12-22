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
# Names/Values such as TitleId and PaymentTypes; no methodName). QueryModifiers says which:
# Marketplace.Subscriptions.lua QuerySubscriptionGroups sends 22 for those the member owns, 33 or
# 35 for those on sale. This service sells none; every member owns the Gold their account says.
OFFERS_PATH = b"/xbos/SubscriptionOfferEnumerate.asmx/Enumerate"
SUBSCRIPTION_OFFERS = "SubscriptionOfferEnumerate"
OWNED = "22"
# The leaves ConvertEnumXmlToTable requires of a group, its subscription and the instance of its
# offer; one missing fails the page. The offer id is one the genuine 2013 home names as a Live
# subscription of the dashboard (EcoSubscriptionEnding); the numbers no page interprets are 0 or 1.
GOLD_GROUP = {"subscriptionGroupId": "1", "subscriptionGroupTitle": "Xbox LIVE Gold",
              "subscriptionGroupReducedTitle": "Xbox LIVE Gold",
              "subscriptionGroupDescription": "Xbox LIVE Gold Membership",
              "subscriptionGroupReducedDescription": "Xbox LIVE Gold Membership",
              "isGroupUserOwned": "true", "tierId": "6"}
# The page takes an empty text for a missing one and refuses the whole answer (8C150006).
GOLD_SUBSCRIPTION = {"productId": "8000001a-0000-4000-8000-0000fffe07d1", "productTypeId": "51",
                     "titleId": "-129071", "isCancelable": "false", "duration": "12",
                     "durationTypeId": "1", "subscriptionTitle": "Xbox LIVE Gold",
                     "subscriptionReducedTitle": "Xbox LIVE Gold",
                     "subscriptionDescription": "Xbox LIVE Gold Membership",
                     "subscriptionReducedDescription": "Xbox LIVE Gold Membership",
                     "billingFrequencyText": "12 months", "billingFrequencyId": "1"}
GOLD_OFFER = {"offerId": "8000001a-0000-4000-8000-0000fffe07d1",
              "legacyOfferId": "0xFFFE07D18000001A", "trial": "false"}
GOLD_INSTANCE = {"priceText": "", "price": "0", "paymentType": "1", "offerType": "1", "taxType": "0",
                 "isOfferInstanceUserOwned": "true"}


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


def leaves(values: dict[str, str]) -> str:
    return "".join(f"<live:{name}>{value}</live:{name}>" for name, value in values.items())


def gold_membership() -> str:
    return (f'<entry live:itemNum="1">{leaves(GOLD_GROUP)}<live:subscription>'
            f"{leaves(GOLD_SUBSCRIPTION)}<live:offers><live:offer>{leaves(GOLD_OFFER)}"
            f"<live:offerInstances><live:offerInstance>{leaves(GOLD_INSTANCE)}"
            "<live:userTypes><live:userType>1</live:userType></live:userTypes>"
            "</live:offerInstance></live:offerInstances></live:offer></live:offers>"
            "</live:subscription></entry>")


def empty_feed(method: str, now: datetime.datetime | None = None) -> bytes:
    return feed(method, [], now)


def feed(method: str, entries: list[str], now: datetime.datetime | None = None) -> bytes:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    when = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<feed xmlns:live="http://www.live.com/marketplace" xmlns="http://www.w3.org/2005/Atom">'
            f'<live:totalItems>{len(entries)}</live:totalItems>'
            f'<live:numItems>{len(entries)}</live:numItems>'
            f'<title>{method} Results</title><updated>{when}</updated>'
            f'{"".join(entries)}</feed>').encode("utf-8")


def subscription_offers(body: bytes, now: datetime.datetime | None = None) -> bytes:
    try:
        fields = dict(urllib.parse.parse_qsl(body.decode("ascii"), strict_parsing=True))
    except (UnicodeDecodeError, ValueError) as error:
        raise MarketplaceError(f"not an offer query: {error}") from None
    if "UserPuid" not in fields:
        raise MarketplaceError("offer query without a UserPuid")
    owned = fields.get("QueryModifiers") == OWNED
    return feed(SUBSCRIPTION_OFFERS, [gold_membership()] if owned else [], now)


def purchase_history(body: bytes, now: datetime.datetime | None = None) -> bytes:
    method, _ = parse_query(body)
    if method != PURCHASE_HISTORY:
        raise MarketplaceError(f"history method {method!r} not implemented")
    return empty_feed(PURCHASE_HISTORY, now)


def http_response(status: str, body: bytes) -> bytes:
    return (f"HTTP/1.0 {status}\r\nContent-Type: text/xml; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
