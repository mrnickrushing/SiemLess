#!/usr/bin/env python3
"""Fills in SiemLess's App Store listing from listing.json (run by the Codemagic workflow `asc-listing`).

  python3 mobile/appstore/listing.py     # needs APP_STORE_CONNECT_PRIVATE_KEY / _KEY_IDENTIFIER / _ISSUER_ID and PyJWT

Sets, on the app info and the version being prepared: categories, content rights, age rating, texts and URLs,
copyright, a free price and availability (if none yet), screenshots, App Review contact and notes, the newest
processed build, and the TestFlight information. Every section runs even if another fails. Safe to run again.
It never submits anything. Left for the website: App Privacy (no API) and Submit for Review.
"""
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

import jwt

from asc_key import pem  # next to this file

BUNDLE_ID = "com.rushingtechnologies.siemless"
API = "https://api.appstoreconnect.apple.com"
BASE = os.path.dirname(os.path.abspath(__file__))
# Version states that can still be edited.
EDITABLE = ("PREPARE_FOR_SUBMISSION", "DEVELOPER_REJECTED", "REJECTED", "METADATA_REJECTED", "INVALID_BINARY")
# Age rating answers that aren't listed in listing.json: frequency questions are NONE, yes/no questions are no.
FREQUENCY = {"NONE", "INFREQUENT_OR_MILD", "FREQUENT_OR_INTENSE"}
LEAVE = {"kidsAgeBand", "ageRatingOverride", "ageRatingOverrideV2", "koreaAgeRatingOverride", "developerAgeRatingInfoUrl"}


def token():
    key = pem(os.environ["APP_STORE_CONNECT_PRIVATE_KEY"])[0]
    now = int(time.time())
    return jwt.encode({"iss": os.environ["APP_STORE_CONNECT_ISSUER_ID"], "iat": now, "exp": now + 1100,
                       "aud": "appstoreconnect-v1"}, key, algorithm="ES256",
                      headers={"kid": os.environ["APP_STORE_CONNECT_KEY_IDENTIFIER"], "typ": "JWT"})


TOKEN = token()


def call(method, path, body=None, ok404=False):
    url = path if path.startswith("http") else API + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            if ok404 and e.code == 404:
                return None
            if e.code >= 500 and attempt < 4:
                # Apple's API has the odd server hiccup: wait and try again.
                print("  %s %s -> %d, retrying" % (method, url, e.code))
                time.sleep(5 * (attempt + 1))
                continue
            raise SystemExit("%s %s -> %d\n%s" % (method, url, e.code, text[:2000]))


def pages(path):
    out, url = [], path
    while url:
        r = call("GET", url)
        out += r.get("data", [])
        url = r.get("links", {}).get("next")
    return out


def read(rel):
    with open(os.path.join(BASE, rel), "rb") as f:
        return f.read()


L = json.loads(read("listing.json"))
failed = []


def section(name):
    """Runs one part of the listing; a failure is reported and the rest still runs."""
    def wrap(fn):
        print("==", name)
        try:
            fn()
        except SystemExit as e:  # call() stops with the API's answer
            print("FAILED", name, "\n", e)
            failed.append(name)
        except Exception as e:  # anything else (a missing key, an upload error): report it, keep going
            print("FAILED", name, "\n", repr(e))
            failed.append(name)
        return fn
    return wrap


def editable(items, key="state"):
    for it in items:
        a = it["attributes"]
        if (a.get(key) or a.get("appStoreState") or a.get("appVersionState")) in EDITABLE:
            return it
    return None


apps = [a for a in call("GET", "/v1/apps?filter[bundleId]=%s" % BUNDLE_ID)["data"] if a["attributes"]["bundleId"] == BUNDLE_ID]
if not apps:
    raise SystemExit("No App Store Connect app with bundle id " + BUNDLE_ID)
APP = apps[0]["id"]
print("APPLE_ID", APP, apps[0]["attributes"]["name"])
infos = pages("/v1/apps/%s/appInfos" % APP)
INFO = editable(infos) or infos[0]
print("appInfo", INFO["id"], INFO["attributes"].get("state") or INFO["attributes"].get("appStoreState"))
versions = pages("/v1/apps/%s/appStoreVersions?filter[platform]=IOS&limit=20" % APP)
VERSION = editable(versions, "appVersionState")
if VERSION is None:
    raise SystemExit("No iOS version is being prepared for submission: %s" % [
        (v["attributes"]["versionString"], v["attributes"].get("appVersionState")) for v in versions])
print("version", VERSION["attributes"]["versionString"], VERSION["id"], VERSION["attributes"].get("appVersionState"))


@section("categories")
def _():
    rel = {}
    for k in ("primaryCategory", "primarySubcategoryOne", "primarySubcategoryTwo", "secondaryCategory"):
        if L.get(k):
            rel[k] = {"data": {"type": "appCategories", "id": L[k]}}
    call("PATCH", "/v1/appInfos/" + INFO["id"], {"data": {"type": "appInfos", "id": INFO["id"], "relationships": rel}})
    print("  " + ", ".join(L[k] for k in ("primaryCategory", "primarySubcategoryOne", "primarySubcategoryTwo", "secondaryCategory") if L.get(k)))


@section("content rights")
def _():
    call("PATCH", "/v1/apps/" + APP, {"data": {"type": "apps", "id": APP,
                                                "attributes": {"contentRightsDeclaration": L["contentRightsDeclaration"]}}})
    print("  " + L["contentRightsDeclaration"])


@section("app info en-US (subtitle, privacy policy)")
def _():
    attrs = {"subtitle": L["subtitle"], "privacyPolicyUrl": L["privacyPolicyUrl"]}
    locs = pages("/v1/appInfos/%s/appInfoLocalizations" % INFO["id"])
    loc = next((x for x in locs if x["attributes"]["locale"] == L["locale"]), None)
    if loc:
        call("PATCH", "/v1/appInfoLocalizations/" + loc["id"], {"data": {"type": "appInfoLocalizations", "id": loc["id"], "attributes": attrs}})
    else:
        attrs.update(locale=L["locale"], name=L["name"])
        call("POST", "/v1/appInfoLocalizations", {"data": {"type": "appInfoLocalizations", "attributes": attrs,
                                                            "relationships": {"appInfo": {"data": {"type": "appInfos", "id": INFO["id"]}}}}})
    print("  subtitle %r" % L["subtitle"])


@section("age rating")
def _():
    decl = call("GET", "/v1/appInfos/%s/ageRatingDeclaration" % INFO["id"])["data"]
    print("  questions: " + ", ".join(sorted(decl["attributes"])))
    want, unknown = {}, []
    for k, v in decl["attributes"].items():
        if k in L["ageRating"]:
            want[k] = L["ageRating"][k]
        elif k in LEAVE:
            continue
        elif isinstance(v, bool) or k in ("gambling", "unrestrictedWebAccess", "lootBox", "seventeenPlus", "advertising",
                                          "ageAssurance", "healthOrWellnessTopics", "messagingAndChat",
                                          "parentalControls", "userGeneratedContent", "socialMedia"):
            want[k] = False
        elif v in FREQUENCY or k in ("contests", "gamblingSimulated") or k.endswith(("Themes", "Violence", "References", "Humor", "Nudity", "Information",
                                           "Simulated", "Contests", "Weapons", "Realistic", "Fantasy", "Sadistic")):
            want[k] = "NONE"
        elif v is None:
            unknown.append(k)
    missing = [k for k in L["ageRating"] if k not in decl["attributes"]]
    if missing:
        print("  not asked by this API version (check on the website): " + ", ".join(missing))
    call("PATCH", "/v1/ageRatingDeclarations/" + decl["id"], {"data": {"type": "ageRatingDeclarations", "id": decl["id"], "attributes": want}})
    for k in sorted(want):
        if want[k] not in ("NONE", False):
            print("  %s: %s" % (k, want[k]))
    if unknown:
        print("  not answered here (answer on the website): " + ", ".join(unknown))


@section("version (copyright)")
def _():
    call("PATCH", "/v1/appStoreVersions/" + VERSION["id"], {"data": {"type": "appStoreVersions", "id": VERSION["id"],
                                                                      "attributes": {"copyright": L["copyright"]}}})
    print("  " + L["copyright"])


VLOC = []


@section("version en-US (description, keywords, promo text, URLs)")
def _():
    attrs = {"description": "\n".join(L["description"]), "keywords": L["keywords"], "promotionalText": L["promotionalText"],
             "supportUrl": L["supportUrl"]}
    assert len(attrs["description"]) <= 4000 and len(attrs["keywords"]) <= 100 and len(attrs["promotionalText"]) <= 170
    locs = pages("/v1/appStoreVersions/%s/appStoreVersionLocalizations" % VERSION["id"])
    loc = next((x for x in locs if x["attributes"]["locale"] == L["locale"]), None)
    if loc:
        call("PATCH", "/v1/appStoreVersionLocalizations/" + loc["id"],
             {"data": {"type": "appStoreVersionLocalizations", "id": loc["id"], "attributes": attrs}})
    else:
        attrs["locale"] = L["locale"]
        loc = call("POST", "/v1/appStoreVersionLocalizations", {"data": {
            "type": "appStoreVersionLocalizations", "attributes": attrs,
            "relationships": {"appStoreVersion": {"data": {"type": "appStoreVersions", "id": VERSION["id"]}}}}})["data"]
    VLOC.append(loc["id"])
    print("  description %d chars, keywords %d" % (len(attrs["description"]), len(attrs["keywords"])))


@section("price (free)")
def _():
    sched = call("GET", "/v1/apps/%s/appPriceSchedule?include=manualPrices" % APP, ok404=True)
    if sched and sched.get("included"):
        print("  already has a price schedule")
        return
    points = pages("/v1/apps/%s/appPricePoints?filter[territory]=USA&limit=200" % APP)
    free = next(p for p in points if float(p["attributes"]["customerPrice"]) == 0)
    call("POST", "/v1/appPriceSchedules", {
        "data": {"type": "appPriceSchedules", "relationships": {
            "app": {"data": {"type": "apps", "id": APP}},
            "baseTerritory": {"data": {"type": "territories", "id": "USA"}},
            "manualPrices": {"data": [{"type": "appPrices", "id": "${free}"}]}}},
        "included": [{"type": "appPrices", "id": "${free}", "attributes": {"startDate": None},
                      "relationships": {"appPricePoint": {"data": {"type": "appPricePoints", "id": free["id"]}}}}]})
    print("  free (USA base)")


@section("availability")
def _():
    have = call("GET", "/v1/apps/%s/appAvailabilityV2" % APP, ok404=True)
    if have and have.get("data"):
        print("  already set")
        return
    ts = [t["id"] for t in pages("/v1/territories?limit=200")]
    call("POST", "/v2/appAvailabilities", {
        "data": {"type": "appAvailabilities", "attributes": {"availableInNewTerritories": True}, "relationships": {
            "app": {"data": {"type": "apps", "id": APP}},
            "territoryAvailabilities": {"data": [{"type": "territoryAvailabilities", "id": "${%s}" % t} for t in ts]}}},
        "included": [{"type": "territoryAvailabilities", "id": "${%s}" % t,
                      "attributes": {"available": True, "releaseDate": None, "preOrderEnabled": False},
                      "relationships": {"territory": {"data": {"type": "territories", "id": t}}}} for t in ts]})
    print("  %d territories" % len(ts))


def upload(set_id, name, data):
    shot = call("POST", "/v1/appScreenshots", {"data": {
        "type": "appScreenshots", "attributes": {"fileName": name, "fileSize": len(data)},
        "relationships": {"appScreenshotSet": {"data": {"type": "appScreenshotSets", "id": set_id}}}}})["data"]
    for op in shot["attributes"]["uploadOperations"]:
        req = urllib.request.Request(op["url"], data=data[op["offset"]:op["offset"] + op["length"]], method=op["method"],
                                     headers={h["name"]: h["value"] for h in op.get("requestHeaders", [])})
        with urllib.request.urlopen(req) as r:
            r.read()
    call("PATCH", "/v1/appScreenshots/" + shot["id"], {"data": {
        "type": "appScreenshots", "id": shot["id"],
        "attributes": {"uploaded": True, "sourceFileChecksum": hashlib.md5(data).hexdigest()}}})


@section("screenshots")
def _():
    if not VLOC:
        raise SystemExit("no version localization")
    sets = pages("/v1/appStoreVersionLocalizations/%s/appScreenshotSets" % VLOC[0])
    for kind, files in L["screenshots"].items():
        s = next((x for x in sets if x["attributes"]["screenshotDisplayType"] == kind), None)
        if s is None:
            s = call("POST", "/v1/appScreenshotSets", {"data": {
                "type": "appScreenshotSets", "attributes": {"screenshotDisplayType": kind},
                "relationships": {"appStoreVersionLocalization": {"data": {"type": "appStoreVersionLocalizations", "id": VLOC[0]}}}}})["data"]
        data = [read("screens/" + f) for f in files]
        want = [hashlib.md5(d).hexdigest() for d in data]
        have = pages("/v1/appScreenshotSets/%s/appScreenshots" % s["id"])
        if [h["attributes"].get("sourceFileChecksum") for h in have] == want:
            print("  %s: %d already there" % (kind, len(files)))
            continue
        for h in have:
            call("DELETE", "/v1/appScreenshots/" + h["id"])
        for f, d in zip(files, data):
            upload(s["id"], f, d)
        print("  %s: uploaded %d" % (kind, len(files)))


# The contact App Review (and TestFlight) may call: personal, so never in this public repo. Codemagic variables.
REVIEW_ENV = ("SIEMLESS_REVIEW_FIRST_NAME", "SIEMLESS_REVIEW_LAST_NAME", "SIEMLESS_REVIEW_PHONE", "SIEMLESS_REVIEW_EMAIL")


def contact():
    """The contact attributes that are set (all four, or none while the variables are missing)."""
    if any(not os.environ.get(k) for k in REVIEW_ENV):
        return {}
    first, last, phone, email = (os.environ[k] for k in REVIEW_ENV)
    return {"contactFirstName": first, "contactLastName": last, "contactPhone": phone, "contactEmail": email}


@section("app review contact and notes")
def _():
    attrs = dict(contact(), demoAccountRequired=False)
    attrs["notes"] = "\n".join((L.get("review") or {}).get("notes") or [])
    have = call("GET", "/v1/appStoreVersions/%s/appStoreReviewDetail" % VERSION["id"], ok404=True)
    if have and have.get("data"):
        rid = have["data"]["id"]
        if not contact():  # Apple takes the first version without a contact, but no later change
            print("  left as it is: contact MISSING (set %s)" % ", ".join(REVIEW_ENV))
            return
        call("PATCH", "/v1/appStoreReviewDetails/" + rid, {"data": {"type": "appStoreReviewDetails", "id": rid, "attributes": attrs}})
    else:
        call("POST", "/v1/appStoreReviewDetails", {"data": {"type": "appStoreReviewDetails", "attributes": attrs, "relationships": {
            "appStoreVersion": {"data": {"type": "appStoreVersions", "id": VERSION["id"]}}}}})
    print("  contact %s, no sign-in needed, notes %d chars" % ("set" if contact() else "MISSING (set " + ", ".join(REVIEW_ENV) + ")",
                                                               len(attrs["notes"])))


BUILD = []


@section("build")
def _():
    vs = VERSION["attributes"]["versionString"]
    builds = call("GET", "/v1/builds?filter[app]=%s&filter[preReleaseVersion.version]=%s&filter[processingState]=VALID"
                         "&filter[expired]=false&sort=-uploadedDate&limit=1" % (APP, vs))["data"]
    if not builds:
        raise SystemExit("no processed build of version %s yet" % vs)
    b = builds[0]
    if b["attributes"].get("usesNonExemptEncryption") is None:
        call("PATCH", "/v1/builds/" + b["id"], {"data": {"type": "builds", "id": b["id"], "attributes": {"usesNonExemptEncryption": False}}})
    call("PATCH", "/v1/appStoreVersions/%s/relationships/build" % VERSION["id"], {"data": {"type": "builds", "id": b["id"]}})
    BUILD.append(b["attributes"]["version"])
    print("  build %s (uploaded %s)" % (b["attributes"]["version"], b["attributes"].get("uploadedDate")))


@section("TestFlight beta information")
def _():
    beta = L.get("beta") or {}
    attrs = {"description": beta.get("description"), "privacyPolicyUrl": L["privacyPolicyUrl"]}
    if contact():
        attrs["feedbackEmail"] = contact()["contactEmail"]
    locs = pages("/v1/apps/%s/betaAppLocalizations" % APP)
    loc = next((x for x in locs if x["attributes"]["locale"] == L["locale"]), None)
    if loc:
        call("PATCH", "/v1/betaAppLocalizations/" + loc["id"], {"data": {"type": "betaAppLocalizations", "id": loc["id"], "attributes": attrs}})
    else:
        attrs["locale"] = L["locale"]
        call("POST", "/v1/betaAppLocalizations", {"data": {"type": "betaAppLocalizations", "attributes": attrs,
                                                            "relationships": {"app": {"data": {"type": "apps", "id": APP}}}}})
    if not contact():  # Apple refuses beta review details without a contact
        print("  beta description set; feedback email and contact MISSING")
        return
    det = call("GET", "/v1/apps/%s/betaAppReviewDetail" % APP)["data"]
    call("PATCH", "/v1/betaAppReviewDetails/" + det["id"], {"data": {"type": "betaAppReviewDetails", "id": det["id"],
                                                                      "attributes": dict(contact(), demoAccountRequired=False, notes=attrs["description"])}})
    print("  beta description, feedback email and contact set")


print("== CHECK")
open_items = []
try:
    v = call("GET", "/v1/appStoreVersions/%s?include=build" % VERSION["id"])
    if not v["data"]["relationships"]["build"]["data"]:
        open_items.append("no build on the version")
    sets = {x["attributes"]["screenshotDisplayType"]: x["id"] for x in
            pages("/v1/appStoreVersionLocalizations/%s/appScreenshotSets" % VLOC[0])}
    for kind, files in L["screenshots"].items():
        shots = pages("/v1/appScreenshotSets/%s/appScreenshots" % sets[kind]) if kind in sets else []
        states = [((x["attributes"].get("assetDeliveryState") or {}).get("state")) for x in shots]
        print("  screenshots %s: %d of %d, %s" % (kind, len(shots), len(files), ", ".join(sorted({str(x) for x in states})) or "none"))
        if len(shots) != len(files) or "FAILED" in states:
            open_items.append("screenshots %s" % kind)
except SystemExit as e:
    open_items.append("check failed: %s" % e)
if not contact():
    open_items.append("App Review contact: set " + ", ".join(REVIEW_ENV))
open_items += ["website: App Privacy answers", "website: Submit for Review (only when told)"]
for o in open_items:
    print("  OPEN:", o)

print("LISTING", "done" if not failed else "FAILED: " + ", ".join(failed))
sys.exit(1 if failed else 0)
