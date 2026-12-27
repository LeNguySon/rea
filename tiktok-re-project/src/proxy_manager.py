"""Proxy Pool & IP-to-Device Binding Manager — Module 6 of Device Trust System.

Enforces the golden anti-bot rule:
    1 device_id = 1 openudid = 1 proxy = 1 region

Validates proxy URL syntax, persists a SQLite `proxy_pool` table inside the
same database file as `DeviceStore`, binds proxies 1-to-1 to devices, tracks
success/failure counters, and penalises trust score when a device rotates IP
mid-lifecycle without a full reinstall.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
import ipaddress
import json
import logging
import random as _random
import re
import threading
import time
import urllib.parse
import urllib.request
from typing import TYPE_CHECKING, Any, Final

from .exceptions import DeviceStoreError
from .hardware_dna import generate_luhn_iccid

if TYPE_CHECKING:
    from .device_register import DeviceProfile
    from .device_store import DeviceStore

logger = logging.getLogger(__name__)

_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_GEO_PROBE_MAX_BYTES: Final[int] = 65_536


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _parse_bounded_json_bytes(raw_bytes: bytes | bytearray) -> Any:
    if len(raw_bytes) > _GEO_PROBE_MAX_BYTES:
        raise ValueError(f"GeoIP response exceeds {_GEO_PROBE_MAX_BYTES}-byte limit")
    return json.loads(bytes(raw_bytes).decode("utf-8"))


def _read_probe_json(resp: Any) -> Any:
    raw_content = getattr(resp, "content", None)
    if isinstance(raw_content, (bytes, bytearray)):
        return _parse_bounded_json_bytes(raw_content)
    return resp.json()


# ============================================================================
# MOBILE CARRIER, SIM & RADIO TELEMETRY SYNCHRONIZATION ENGINE
# ============================================================================

@dataclass(frozen=True, slots=True)
class CarrierSpec:
    """Real-world mobile operator specification (ITU-T E.212 MCC/MNC & ASN/ISP tokens)."""

    region: str
    carrier_name: str
    mcc: str
    mnc: str
    language: str
    tz_name: str
    tz_offset: int
    asn_keywords: tuple[str, ...] = ()

    @property
    def mcc_mnc(self) -> str:
        return f"{self.mcc}{self.mnc}"


# Multi-operator cellular carrier catalog by ISO-3166-1 alpha-2 country
MOBILE_CARRIERS_BY_REGION: Final[dict[str, tuple[CarrierSpec, ...]]] = {
    "VN": (
        CarrierSpec("VN", "Viettel", "452", "04", "vi", "Asia/Ho_Chi_Minh", 25200, ("viettel", "as7552")),
        CarrierSpec("VN", "Vinaphone", "452", "02", "vi", "Asia/Ho_Chi_Minh", 25200, ("vinaphone", "vnpt", "as45899")),
        CarrierSpec("VN", "Mobifone", "452", "01", "vi", "Asia/Ho_Chi_Minh", 25200, ("mobifone", "as131429")),
        CarrierSpec("VN", "Vietnamobile", "452", "05", "vi", "Asia/Ho_Chi_Minh", 25200, ("vietnamobile", "as38731")),
    ),
    "US": (
        CarrierSpec("US", "T-Mobile", "310", "260", "en", "America/New_York", -18000, ("t-mobile", "tmobile", "as21928")),
        CarrierSpec("US", "Verizon", "311", "480", "en", "America/New_York", -18000, ("verizon", "cellco", "as22394", "as6167")),
        CarrierSpec("US", "AT&T", "310", "410", "en", "America/New_York", -18000, ("at&t", "att", "as7018", "as20057")),
    ),
    "GB": (
        CarrierSpec("GB", "EE", "234", "30", "en", "Europe/London", 0, ("ee", "everything everywhere", "as12576")),
        CarrierSpec("GB", "O2", "234", "10", "en", "Europe/London", 0, ("o2", "telefonica uk", "as5089")),
        CarrierSpec("GB", "Vodafone", "234", "15", "en", "Europe/London", 0, ("vodafone", "as5378")),
        CarrierSpec("GB", "Three", "234", "20", "en", "Europe/London", 0, ("three", "hutchison", "as206067")),
    ),
    "BR": (
        CarrierSpec("BR", "Claro BR", "724", "05", "pt", "America/Sao_Paulo", -10800, ("claro", "embratel", "as28573")),
        CarrierSpec("BR", "Vivo", "724", "06", "pt", "America/Sao_Paulo", -10800, ("vivo", "telefonica brasil", "as26599")),
        CarrierSpec("BR", "TIM", "724", "02", "pt", "America/Sao_Paulo", -10800, ("tim", "as26615")),
    ),
    "MX": (
        CarrierSpec("MX", "Telcel", "334", "020", "es", "America/Mexico_City", -21600, ("telcel", "uninet", "as8151")),
        CarrierSpec("MX", "AT&T Mexico", "334", "050", "es", "America/Mexico_City", -21600, ("at&t", "iusacell", "as28403")),
        CarrierSpec("MX", "Movistar", "334", "030", "es", "America/Mexico_City", -21600, ("movistar", "pegaso")),
    ),
    "SG": (
        CarrierSpec("SG", "Singtel", "525", "01", "en", "Asia/Singapore", 28800, ("singtel", "as7473")),
        CarrierSpec("SG", "StarHub", "525", "05", "en", "Asia/Singapore", 28800, ("starhub", "as4657")),
        CarrierSpec("SG", "M1", "525", "03", "en", "Asia/Singapore", 28800, ("m1", "as4773")),
    ),
    "TH": (
        CarrierSpec("TH", "AIS", "520", "01", "th", "Asia/Bangkok", 25200, ("ais", "advanced wireless", "as45430")),
        CarrierSpec("TH", "True Move", "520", "04", "th", "Asia/Bangkok", 25200, ("true", "truemove", "as132280")),
        CarrierSpec("TH", "DTAC", "520", "05", "th", "Asia/Bangkok", 25200, ("dtac", "trinet", "as24378")),
    ),
    "ID": (
        CarrierSpec("ID", "Telkomsel", "510", "10", "id", "Asia/Jakarta", 25200, ("telkomsel", "as23693")),
        CarrierSpec("ID", "Indosat", "510", "01", "id", "Asia/Jakarta", 25200, ("indosat", "ooredoo", "as4761")),
        CarrierSpec("ID", "XL", "510", "11", "id", "Asia/Jakarta", 25200, ("xl", "axiata", "as24203")),
    ),
    "PH": (
        CarrierSpec("PH", "Globe", "515", "02", "en", "Asia/Manila", 28800, ("globe", "as4775")),
        CarrierSpec("PH", "Smart", "515", "03", "en", "Asia/Manila", 28800, ("smart", "pldt", "as10139")),
        CarrierSpec("PH", "DITO", "515", "66", "en", "Asia/Manila", 28800, ("dito", "as139831")),
    ),
    "MY": (
        CarrierSpec("MY", "Maxis", "502", "12", "ms", "Asia/Kuala_Lumpur", 28800, ("maxis", "as9534")),
        CarrierSpec("MY", "Celcom", "502", "19", "ms", "Asia/Kuala_Lumpur", 28800, ("celcom", "digi", "as10030")),
        CarrierSpec("MY", "U Mobile", "502", "18", "ms", "Asia/Kuala_Lumpur", 28800, ("u mobile", "umobile", "as38466")),
    ),
    "DE": (
        CarrierSpec("DE", "Deutsche Telekom", "262", "01", "de", "Europe/Berlin", 3600, ("telekom", "dtag", "as3320")),
        CarrierSpec("DE", "Vodafone DE", "262", "02", "de", "Europe/Berlin", 3600, ("vodafone", "as3209")),
        CarrierSpec("DE", "O2 DE", "262", "07", "de", "Europe/Berlin", 3600, ("o2", "telefonica", "as6805")),
    ),
    "FR": (
        CarrierSpec("FR", "Orange", "208", "01", "fr", "Europe/Paris", 3600, ("orange", "as3215")),
        CarrierSpec("FR", "SFR", "208", "10", "fr", "Europe/Paris", 3600, ("sfr", "as15557")),
        CarrierSpec("FR", "Free Mobile", "208", "15", "fr", "Europe/Paris", 3600, ("free", "proxad", "as12322")),
    ),
    "JP": (
        CarrierSpec("JP", "NTT Docomo", "440", "10", "ja", "Asia/Tokyo", 32400, ("docomo", "ntt", "as9605")),
        CarrierSpec("JP", "SoftBank", "440", "20", "ja", "Asia/Tokyo", 32400, ("softbank", "as17676")),
        CarrierSpec("JP", "au", "440", "50", "ja", "Asia/Tokyo", 32400, ("kddi", "au", "as2516")),
    ),
    "KR": (
        CarrierSpec("KR", "SKT", "450", "05", "ko", "Asia/Seoul", 32400, ("sk telecom", "skt", "as9644")),
        CarrierSpec("KR", "KT", "450", "08", "ko", "Asia/Seoul", 32400, ("kt", "kornet", "as4766")),
        CarrierSpec("KR", "LG U+", "450", "06", "ko", "Asia/Seoul", 32400, ("lg", "uplus", "as3786")),
    ),
    "ES": (
        CarrierSpec("ES", "Movistar ES", "214", "07", "es", "Europe/Madrid", 3600, ("telefonica", "movistar", "as3352")),
        CarrierSpec("ES", "Vodafone ES", "214", "01", "es", "Europe/Madrid", 3600, ("vodafone", "as12430")),
        CarrierSpec("ES", "Orange ES", "214", "03", "es", "Europe/Madrid", 3600, ("orange", "masorange", "as12479")),
    ),
    "IT": (
        CarrierSpec("IT", "TIM IT", "222", "01", "it", "Europe/Rome", 3600, ("telecom italia", "tim", "as3269")),
        CarrierSpec("IT", "Vodafone IT", "222", "10", "it", "Europe/Rome", 3600, ("vodafone", "as30722")),
        CarrierSpec("IT", "WindTre", "222", "88", "it", "Europe/Rome", 3600, ("wind", "windtre", "as1267")),
    ),
    "NL": (
        CarrierSpec("NL", "KPN", "204", "08", "nl", "Europe/Amsterdam", 3600, ("kpn", "as1136")),
        CarrierSpec("NL", "VodafoneZiggo", "204", "04", "nl", "Europe/Amsterdam", 3600, ("vodafone", "ziggo", "as33915")),
        CarrierSpec("NL", "Odido", "204", "16", "nl", "Europe/Amsterdam", 3600, ("odido", "t-mobile", "as31615")),
    ),
    "PL": (
        CarrierSpec("PL", "Orange PL", "260", "03", "pl", "Europe/Warsaw", 3600, ("orange", "as5617")),
        CarrierSpec("PL", "Play", "260", "06", "pl", "Europe/Warsaw", 3600, ("play", "p4", "as39603")),
        CarrierSpec("PL", "Plus", "260", "01", "pl", "Europe/Warsaw", 3600, ("polkomtel", "plus", "as8374")),
    ),
    "CA": (
        CarrierSpec("CA", "Rogers", "302", "720", "en", "America/Toronto", -18000, ("rogers", "as812")),
        CarrierSpec("CA", "Bell", "302", "610", "en", "America/Toronto", -18000, ("bell", "as577")),
        CarrierSpec("CA", "Telus", "302", "220", "en", "America/Toronto", -18000, ("telus", "as852")),
    ),
    "AU": (
        CarrierSpec("AU", "Telstra", "505", "01", "en", "Australia/Sydney", 36000, ("telstra", "as1221")),
        CarrierSpec("AU", "Optus", "505", "02", "en", "Australia/Sydney", 36000, ("optus", "singtel", "as4804")),
        CarrierSpec("AU", "Vodafone AU", "505", "03", "en", "Australia/Sydney", 36000, ("vodafone", "tpg", "as7545")),
    ),
    "TW": (
        CarrierSpec("TW", "Chunghwa Telecom", "466", "92", "zh", "Asia/Taipei", 28800, ("chunghwa", "hinet", "as3462")),
        CarrierSpec("TW", "Taiwan Mobile", "466", "97", "zh", "Asia/Taipei", 28800, ("taiwan mobile", "tfn", "as9924")),
        CarrierSpec("TW", "FarEasTone", "466", "01", "zh", "Asia/Taipei", 28800, ("fareastone", "fetnet", "as9674")),
    ),
    "HK": (
        CarrierSpec("HK", "CSL", "454", "00", "zh", "Asia/Hong_Kong", 28800, ("csl", "hkt", "pccw", "as4760")),
        CarrierSpec("HK", "CMHK", "454", "12", "zh", "Asia/Hong_Kong", 28800, ("china mobile hong kong", "cmhk", "as9231")),
        CarrierSpec("HK", "SmarTone", "454", "06", "zh", "Asia/Hong_Kong", 28800, ("smartone", "as17924")),
    ),
    "IN": (
        CarrierSpec("IN", "Jio", "405", "874", "en", "Asia/Kolkata", 19800, ("jio", "reliance", "as55836")),
        CarrierSpec("IN", "Airtel", "404", "45", "en", "Asia/Kolkata", 19800, ("airtel", "bharti", "as24560")),
        CarrierSpec("IN", "Vi India", "404", "20", "en", "Asia/Kolkata", 19800, ("vodafone idea", "as38266")),
    ),
    "PK": (
        CarrierSpec("PK", "Jazz", "410", "01", "ur", "Asia/Karachi", 18000, ("jazz", "mobilink", "pmcl", "as45669")),
        CarrierSpec("PK", "Zong", "410", "04", "ur", "Asia/Karachi", 18000, ("zong", "cmpak", "as59257")),
    ),
    "BD": (
        CarrierSpec("BD", "Grameenphone", "470", "01", "bn", "Asia/Dhaka", 21600, ("grameenphone", "as24389")),
        CarrierSpec("BD", "Robi", "470", "02", "bn", "Asia/Dhaka", 21600, ("robi", "axiata", "as24432")),
    ),
    "TR": (
        CarrierSpec("TR", "Turkcell", "286", "01", "tr", "Europe/Istanbul", 10800, ("turkcell", "superonline", "as16135", "as34984")),
        CarrierSpec("TR", "Vodafone TR", "286", "02", "tr", "Europe/Istanbul", 10800, ("vodafone net", "as15924")),
        CarrierSpec("TR", "Turk Telekom", "286", "03", "tr", "Europe/Istanbul", 10800, ("turk telekom", "ttnet", "as9121")),
    ),
    "AE": (
        CarrierSpec("AE", "Etisalat", "424", "02", "ar", "Asia/Dubai", 14400, ("etisalat", "emirates telecom", "as5384")),
        CarrierSpec("AE", "du", "424", "03", "ar", "Asia/Dubai", 14400, ("emirates integrated", "du", "as15802")),
    ),
    "SA": (
        CarrierSpec("SA", "STC", "420", "01", "ar", "Asia/Riyadh", 10800, ("saudi telecom", "stc", "as25019")),
        CarrierSpec("SA", "Mobily", "420", "03", "ar", "Asia/Riyadh", 10800, ("mobily", "etihad etisalat", "as35753")),
        CarrierSpec("SA", "Zain SA", "420", "04", "ar", "Asia/Riyadh", 10800, ("zain", "as43766")),
    ),
    "QA": (
        CarrierSpec("QA", "Ooredoo QA", "427", "01", "ar", "Asia/Qatar", 10800, ("ooredoo", "qtel", "as8781")),
        CarrierSpec("QA", "Vodafone QA", "427", "02", "ar", "Asia/Qatar", 10800, ("vodafone qatar", "as48728")),
    ),
    "KW": (
        CarrierSpec("KW", "Zain KW", "419", "02", "ar", "Asia/Kuwait", 10800, ("zain kuwait", "as42961")),
        CarrierSpec("KW", "Ooredoo KW", "419", "03", "ar", "Asia/Kuwait", 10800, ("ooredoo kuwait", "wataniya", "as29357")),
    ),
    "IL": (
        CarrierSpec("IL", "Cellcom", "425", "02", "he", "Asia/Jerusalem", 7200, ("cellcom", "as1680")),
        CarrierSpec("IL", "Partner", "425", "01", "he", "Asia/Jerusalem", 7200, ("partner", "012 smile", "as12400")),
    ),
    "EG": (
        CarrierSpec("EG", "Vodafone EG", "602", "02", "ar", "Africa/Cairo", 7200, ("vodafone data", "vodafone egypt", "as36992")),
        CarrierSpec("EG", "WE Telecom", "602", "04", "ar", "Africa/Cairo", 7200, ("telecom egypt", "te data", "as8452")),
    ),
    "ZA": (
        CarrierSpec("ZA", "Vodacom", "655", "01", "en", "Africa/Johannesburg", 7200, ("vodacom", "as29975")),
        CarrierSpec("ZA", "MTN ZA", "655", "10", "en", "Africa/Johannesburg", 7200, ("mtn", "as16637")),
    ),
    "NG": (
        CarrierSpec("NG", "MTN NG", "621", "30", "en", "Africa/Lagos", 3600, ("mtn nigeria", "as29465")),
        CarrierSpec("NG", "Airtel NG", "621", "20", "en", "Africa/Lagos", 3600, ("airtel networks", "as36873")),
    ),
    "MA": (
        CarrierSpec("MA", "Maroc Telecom", "604", "01", "fr", "Africa/Casablanca", 3600, ("maroc telecom", "iam", "as6713")),
        CarrierSpec("MA", "Orange MA", "604", "00", "fr", "Africa/Casablanca", 3600, ("meditel", "orange maroc", "as36925")),
    ),
    "KE": (
        CarrierSpec("KE", "Safaricom", "639", "02", "en", "Africa/Nairobi", 10800, ("safaricom", "as33771")),
        CarrierSpec("KE", "Airtel KE", "639", "03", "en", "Africa/Nairobi", 10800, ("airtel kenya", "as36914")),
    ),
    "AR": (
        CarrierSpec("AR", "Personal", "722", "34", "es", "America/Argentina/Buenos_Aires", -10800, ("telecom argentina", "personal", "as7303")),
        CarrierSpec("AR", "Claro AR", "722", "310", "es", "America/Argentina/Buenos_Aires", -10800, ("amx argentina", "claro", "as10481")),
    ),
    "CO": (
        CarrierSpec("CO", "Claro CO", "732", "101", "es", "America/Bogota", -18000, ("comcel", "telmex colombia", "claro", "as10620")),
        CarrierSpec("CO", "Movistar CO", "732", "123", "es", "America/Bogota", -18000, ("colombia telecomunicaciones", "movistar", "as3816")),
    ),
    "CL": (
        CarrierSpec("CL", "Entel CL", "730", "01", "es", "America/Santiago", -14400, ("entel", "as27651")),
        CarrierSpec("CL", "Movistar CL", "730", "02", "es", "America/Santiago", -14400, ("telefonica chile", "movistar", "as7418")),
    ),
    "PE": (
        CarrierSpec("PE", "Movistar PE", "716", "06", "es", "America/Lima", -18000, ("telefonica del peru", "as6147")),
        CarrierSpec("PE", "Claro PE", "716", "10", "es", "America/Lima", -18000, ("america movil peru", "as12252")),
    ),
    "EC": (
        CarrierSpec("EC", "Claro EC", "740", "01", "es", "America/Guayaquil", -18000, ("conecel", "claro", "as27738")),
        CarrierSpec("EC", "Movistar EC", "740", "00", "es", "America/Guayaquil", -18000, ("otecel", "movistar", "as28006")),
    ),
    "RO": (
        CarrierSpec("RO", "Orange RO", "226", "10", "ro", "Europe/Bucharest", 7200, ("orange romania", "as8953")),
        CarrierSpec("RO", "Digi RO", "226", "05", "ro", "Europe/Bucharest", 7200, ("rcs & rds", "digi", "as8708")),
    ),
    "CZ": (
        CarrierSpec("CZ", "T-Mobile CZ", "230", "01", "cs", "Europe/Prague", 3600, ("t-mobile czech", "as13036")),
        CarrierSpec("CZ", "O2 CZ", "230", "02", "cs", "Europe/Prague", 3600, ("o2 czech", "as5610")),
    ),
    "HU": (
        CarrierSpec("HU", "Telekom HU", "216", "30", "hu", "Europe/Budapest", 3600, ("magyar telekom", "as5483")),
        CarrierSpec("HU", "Yettel HU", "216", "01", "hu", "Europe/Budapest", 3600, ("yettel", "telenor", "as8462")),
    ),
    "SE": (
        CarrierSpec("SE", "Telia SE", "240", "01", "sv", "Europe/Stockholm", 3600, ("telia", "as3301")),
        CarrierSpec("SE", "Tele2 SE", "240", "07", "sv", "Europe/Stockholm", 3600, ("tele2", "as1257")),
    ),
    "NO": (
        CarrierSpec("NO", "Telenor NO", "242", "01", "no", "Europe/Oslo", 3600, ("telenor", "as2119")),
        CarrierSpec("NO", "Telia NO", "242", "02", "no", "Europe/Oslo", 3600, ("telia norge", "netcom", "as12929")),
    ),
    "DK": (
        CarrierSpec("DK", "TDC", "238", "01", "da", "Europe/Copenhagen", 3600, ("tdc", "yousee", "as3292")),
        CarrierSpec("DK", "Telenor DK", "238", "02", "da", "Europe/Copenhagen", 3600, ("telenor a/s", "as43557")),
    ),
    "FI": (
        CarrierSpec("FI", "Elisa", "244", "05", "fi", "Europe/Helsinki", 7200, ("elisa", "as6667")),
        CarrierSpec("FI", "Telia FI", "244", "91", "fi", "Europe/Helsinki", 7200, ("telia finland", "as1759")),
    ),
    "CH": (
        CarrierSpec("CH", "Swisscom", "228", "01", "de", "Europe/Zurich", 3600, ("swisscom", "as3303")),
        CarrierSpec("CH", "Sunrise", "228", "02", "de", "Europe/Zurich", 3600, ("sunrise", "upc", "as6730")),
    ),
    "AT": (
        CarrierSpec("AT", "A1 Telekom", "232", "01", "de", "Europe/Vienna", 3600, ("a1 telekom", "as8447")),
        CarrierSpec("AT", "Magenta AT", "232", "03", "de", "Europe/Vienna", 3600, ("t-mobile austria", "magenta", "as8412")),
    ),
    "BE": (
        CarrierSpec("BE", "Proximus", "206", "01", "nl", "Europe/Brussels", 3600, ("proximus", "belgacom", "as5432")),
        CarrierSpec("BE", "Telenet", "206", "05", "nl", "Europe/Brussels", 3600, ("telenet", "base", "as6848")),
    ),
    "IE": (
        CarrierSpec("IE", "Vodafone IE", "272", "01", "en", "Europe/Dublin", 0, ("vodafone ireland", "as15502")),
        CarrierSpec("IE", "Three IE", "272", "05", "en", "Europe/Dublin", 0, ("three ireland", "hutchison", "as31122")),
    ),
    "PT": (
        CarrierSpec("PT", "MEO", "268", "06", "pt", "Europe/Lisbon", 0, ("meo", "pt comunicacoes", "altice", "as3243")),
        CarrierSpec("PT", "NOS", "268", "03", "pt", "Europe/Lisbon", 0, ("nos comunicacoes", "zon", "as2860")),
    ),
    "GR": (
        CarrierSpec("GR", "Cosmote", "202", "01", "el", "Europe/Athens", 7200, ("ote", "cosmote", "as6799")),
        CarrierSpec("GR", "Vodafone GR", "202", "05", "el", "Europe/Athens", 7200, ("vodafone-panafon", "as3329")),
    ),
    "BG": (
        CarrierSpec("BG", "A1 BG", "284", "01", "bg", "Europe/Sofia", 7200, ("a1 bulgaria", "mobiltel", "as13124")),
        CarrierSpec("BG", "Vivacom", "284", "03", "bg", "Europe/Sofia", 7200, ("vivacom", "btc", "as8866")),
    ),
    "HR": (
        CarrierSpec("HR", "Hrvatski Telekom", "219", "01", "hr", "Europe/Zagreb", 3600, ("hrvatski telekom", "t-com", "as5391")),
        CarrierSpec("HR", "A1 HR", "219", "10", "hr", "Europe/Zagreb", 3600, ("a1 hrvatska", "vipnet", "as13046")),
    ),
    "SK": (
        CarrierSpec("SK", "Slovak Telekom", "231", "02", "sk", "Europe/Bratislava", 3600, ("slovak telekom", "as6855")),
        CarrierSpec("SK", "Orange SK", "231", "01", "sk", "Europe/Bratislava", 3600, ("orange slovensko", "as15962")),
    ),
    "UA": (
        CarrierSpec("UA", "Kyivstar", "255", "03", "uk", "Europe/Kyiv", 7200, ("kyivstar", "as15895")),
        CarrierSpec("UA", "Vodafone UA", "255", "01", "uk", "Europe/Kyiv", 7200, ("vodafone ukraine", "mts", "as21497")),
    ),
    "KZ": (
        CarrierSpec("KZ", "Kcell", "401", "02", "ru", "Asia/Almaty", 18000, ("kcell", "kazakhtelecom", "as9198")),
        CarrierSpec("KZ", "Beeline KZ", "401", "01", "ru", "Asia/Almaty", 18000, ("kar-tel", "beeline", "as41798")),
    ),
    "NZ": (
        CarrierSpec("NZ", "Spark NZ", "530", "05", "en", "Pacific/Auckland", 43200, ("spark", "telecom new zealand", "as4771")),
        CarrierSpec("NZ", "One NZ", "530", "01", "en", "Pacific/Auckland", 43200, ("vodafone new zealand", "one nz", "as9500")),
    ),
    "LT": (
        CarrierSpec("LT", "Telia LT", "246", "01", "lt", "Europe/Vilnius", 7200, ("telia lietuva", "omnitel", "as8764")),
    ),
    "LV": (
        CarrierSpec("LV", "LMT", "247", "01", "lv", "Europe/Riga", 7200, ("latvijas mobilais", "lmt", "as21178")),
    ),
    "EE": (
        CarrierSpec("EE", "Telia EE", "248", "01", "et", "Europe/Tallinn", 7200, ("telia eesti", "elion", "as3249")),
    ),
    "RS": (
        CarrierSpec("RS", "mts", "220", "03", "sr", "Europe/Belgrade", 3600, ("telekom srbija", "mts", "as8400")),
    ),
    "RU": (
        CarrierSpec("RU", "MTS", "250", "01", "ru", "Europe/Moscow", 10800, ("mobile telesystems", "mts", "as8359")),
        CarrierSpec("RU", "MegaFon", "250", "02", "ru", "Europe/Moscow", 10800, ("megafon", "as31133")),
        CarrierSpec("RU", "Beeline", "250", "99", "ru", "Europe/Moscow", 10800, ("vimpelcom", "beeline", "as3216")),
    ),
    "KH": (
        CarrierSpec("KH", "Cellcard", "456", "01", "km", "Asia/Phnom_Penh", 25200, ("cellcard", "camgsm", "as17726")),
        CarrierSpec("KH", "Smart Axiata", "456", "06", "km", "Asia/Phnom_Penh", 25200, ("smart axiata", "as38623")),
    ),
    "LA": (
        CarrierSpec("LA", "Unitel", "457", "03", "lo", "Asia/Vientiane", 25200, ("unitel", "star telecom", "as131178")),
    ),
    "MM": (
        CarrierSpec("MM", "MPT", "414", "01", "my", "Asia/Yangon", 23400, ("myanma posts", "mpt", "as9988")),
    ),
    "NP": (
        CarrierSpec("NP", "Nepal Telecom", "429", "01", "ne", "Asia/Kathmandu", 20700, ("nepal telecom", "ntc", "as23752")),
    ),
    "LK": (
        CarrierSpec("LK", "Dialog", "413", "02", "si", "Asia/Colombo", 19800, ("dialog axiata", "dialog", "as18001")),
    ),
    "UZ": (
        CarrierSpec("UZ", "Beeline UZ", "434", "04", "uz", "Asia/Tashkent", 18000, ("unitel llc", "beeline", "as47331")),
    ),
}


@dataclass(frozen=True, slots=True)
class ProxyNetworkProfile:
    """Resolved regional SIM operator & physical radio interface for a bound proxy."""

    region: str
    carrier: str
    mcc: str
    mnc: str
    mcc_mnc: str
    language: str
    tz_name: str
    tz_offset: int
    network_mode: str  # "wifi" | "cellular_4g" | "cellular_5g"
    access: str        # "wifi" | "4g" | "5g"
    ac2: str           # "wifi5g" | "lte" | "nr"
    egress_ip: str = ""
    asn_org: str = ""


class MobileCarrierProxySynchronizer:
    """Synchronizes Android SIM card (`mcc_mnc`, `carrier`, `sim_serial_iccid`), locale, and
    cellular/Wi-Fi radio stack (`access`, `ac`, `ac2`, `x-net-info`, `rmnet_data0`/`ccmni0`/`wlan0`)
    with a bound mobile or residential proxy."""

    _MOBILE_5G_RE: Final[re.Pattern[str]] = re.compile(
        r"(?:^|[-_=.?&\s])(5g|nr|cellular[-_]?5g|mobile[-_]?5g)(?:$|[-_=.?&\s:])",
        re.IGNORECASE,
    )
    _MOBILE_4G_RE: Final[re.Pattern[str]] = re.compile(
        r"(?:^|[-_=.?&\s])(4g|lte|mobile|cellular|sim|dongle|3g)(?:$|[-_=.?&\s:])",
        re.IGNORECASE,
    )
    _CARRIER_PARAM_RE: Final[re.Pattern[str]] = re.compile(
        r"(?:carrier|isp|operator|telco|sim)[-_=]([a-z0-9_+-]+)",
        re.IGNORECASE,
    )
    _GEO_CACHE_TTL_SEC: Final[float] = 600.0
    _GEO_CACHE_MAX_ENTRIES: Final[int] = 2048
    _GEO_PROBE_CACHE: dict[str, tuple[float, dict[str, str]]] = {}
    _GEO_PROBE_LOCK: threading.Lock = threading.Lock()

    @classmethod
    def clear_geo_probe_cache(cls) -> None:
        with cls._GEO_PROBE_LOCK:
            cls._GEO_PROBE_CACHE.clear()

    @classmethod
    def _keyword_matches(cls, keyword: str, blob_low: str) -> bool:
        kw = (keyword or "").strip().lower()
        if not kw or not blob_low:
            return False
        if len(kw) <= 4:
            return re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", blob_low) is not None
        return kw in blob_low

    @classmethod
    def _spec_matches_hint(cls, spec: CarrierSpec, blob_low: str) -> bool:
        if not blob_low:
            return False
        if cls._keyword_matches(spec.carrier_name, blob_low):
            return True
        return any(cls._keyword_matches(k, blob_low) for k in spec.asn_keywords)

    @classmethod
    def _extract_url_carrier_tokens(cls, proxy_url: str | None) -> str:
        raw = (proxy_url or "").strip()
        if not raw:
            return ""
        if "://" not in raw and raw.count(":") >= 3 and not raw.startswith("["):
            parts = raw.split(":", 3)
            safe_for_hint = f"http://{parts[2]}@{parts[0]}:{parts[1]}"
        elif "://" in raw:
            scheme, rest = raw.split("://", 1)
            if "@" in rest:
                userinfo, hostpart = rest.rsplit("@", 1)
                username = userinfo.split(":", 1)[0]
                safe_for_hint = f"{scheme}://{username}@{hostpart}"
            else:
                safe_for_hint = raw
        else:
            safe_for_hint = raw
        matches = cls._CARRIER_PARAM_RE.findall(safe_for_hint)
        return " ".join(m.lower() for m in matches if m)

    @classmethod
    def _canonical_geo_cache_key(cls, proxy_url: str) -> str:
        from .transport_pipeline import normalize_proxy_url_for_remote_dns

        raw = (proxy_url or "").strip()
        try:
            validated = validate_proxy_url(raw)
            norm = normalize_proxy_url_for_remote_dns(validated) or validated
        except Exception:
            norm = raw
        return hashlib.sha256(norm.encode("utf-8")).hexdigest()

    @classmethod
    def is_proxy_geo_verified(cls, proxy_url: str | None, *, require_live: bool = False) -> bool:
        raw = (proxy_url or "").strip()
        if not raw:
            return False
        if not require_live and cls.proxy_url_has_explicit_region_or_carrier_hint(raw):
            return True
        cache_key = cls._canonical_geo_cache_key(raw)
        now_mono = time.monotonic()
        with cls._GEO_PROBE_LOCK:
            hit = cls._GEO_PROBE_CACHE.get(cache_key)
            if hit is not None and (now_mono - hit[0]) < cls._GEO_CACHE_TTL_SEC:
                cc = hit[1].get("country", "")
                return len(cc) == 2 and cc.isascii() and cc.isalpha()
        return False

    @classmethod
    def proxy_url_has_explicit_region_or_carrier_hint(cls, proxy_url: str | None) -> bool:
        raw = (proxy_url or "").strip()
        if not raw:
            return False
        from .transport_pipeline import extract_region_from_proxy_url

        sentinel = "__NONE__"
        if extract_region_from_proxy_url(raw, default_region=sentinel) != sentinel:
            return True
        carrier_tokens = cls._extract_url_carrier_tokens(raw)
        if not carrier_tokens:
            return False
        for specs in MOBILE_CARRIERS_BY_REGION.values():
            if any(cls._spec_matches_hint(s, carrier_tokens) for s in specs):
                return True
        return False

    @classmethod
    def normalize_radio_mode(cls, mode_or_url: str | None) -> tuple[str, str, str]:
        """Return `(network_mode, access, ac2)` tuple from explicit mode or proxy URL tags.

        Mappings:
          - `"cellular_5g"` / `"5g"` / `"nr"` -> `("cellular_5g", "5g", "nr")`
          - `"cellular_4g"` / `"4g"` / `"lte"` / `"mobile"` -> `("cellular_4g", "4g", "lte")`
          - `"wifi"` (default) -> `("wifi", "wifi", "wifi5g")`
        """
        raw = (mode_or_url or "").strip().lower()
        if raw in ("5g", "nr", "cellular_5g", "mobile_5g"):
            return ("cellular_5g", "5g", "nr")
        if raw in ("4g", "lte", "cellular_4g", "mobile_4g", "mobile", "cellular"):
            return ("cellular_4g", "4g", "lte")
        if raw in ("wifi", "wifi5g", "wlan"):
            return ("wifi", "wifi", "wifi5g")
        if cls._MOBILE_5G_RE.search(raw):
            return ("cellular_5g", "5g", "nr")
        if cls._MOBILE_4G_RE.search(raw):
            return ("cellular_4g", "4g", "lte")
        return ("wifi", "wifi", "wifi5g")

    @classmethod
    def match_carrier_spec(
        cls,
        region: str,
        *,
        hint_text: str = "",
        seed_text: str = "",
    ) -> CarrierSpec:
        """Select the matching `CarrierSpec` for `region` using ISP/ASN/URL hints or deterministic fallback."""
        reg = (region or "US").strip().upper()
        if reg == "UK":
            reg = "GB"
        candidates = MOBILE_CARRIERS_BY_REGION.get(reg)
        blob = (hint_text or "").lower()
        if blob and candidates:
            for spec in candidates:
                if cls._spec_matches_hint(spec, blob):
                    return spec
            for reg_specs in MOBILE_CARRIERS_BY_REGION.values():
                for spec in reg_specs:
                    if spec.region == reg and cls._spec_matches_hint(spec, blob):
                        return spec
        if candidates:
            return candidates[0]
        digest = hashlib.sha256(f"itu_mcc:{reg}".encode("utf-8")).digest()
        synth_mcc = str(600 + (int.from_bytes(digest[:2], "big") % 199))
        return CarrierSpec(reg, f"Carrier-{reg}", synth_mcc, "01", "en", "UTC", 0, ())

    @staticmethod
    def _clean_ip(raw: Any) -> str:
        if not isinstance(raw, str):
            return ""
        candidate = raw.strip()
        if not candidate or len(candidate) > 64:
            return ""
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return ""

    @classmethod
    def _parse_geo_probe_payload(cls, data: Any) -> dict[str, str]:
        if not isinstance(data, dict) or data.get("success") is False:
            return {}
        ip = cls._clean_ip(data.get("ip"))
        raw_country = data.get("country")
        if not isinstance(raw_country, str) or not raw_country.strip():
            raw_country = data.get("country_code")
        raw_cc = raw_country.strip().upper() if isinstance(raw_country, str) else ""
        cc = raw_cc if (len(raw_cc) == 2 and raw_cc.isascii() and raw_cc.isalpha()) else ""
        if cc == "UK":
            cc = "GB"
        raw_org = data.get("org")
        org = raw_org.strip() if isinstance(raw_org, str) else ""
        if not org and isinstance(data.get("connection"), dict):
            conn = data["connection"]
            alt_org = conn.get("org")
            if not isinstance(alt_org, str) or not alt_org.strip():
                alt_org = conn.get("isp")
            org = alt_org.strip() if isinstance(alt_org, str) else ""
        raw_tz = data.get("timezone")
        if isinstance(raw_tz, dict):
            tz_val = raw_tz.get("id")
            tz = tz_val.strip() if isinstance(tz_val, str) else ""
        else:
            tz = raw_tz.strip() if isinstance(raw_tz, str) else ""
        if not ip and not cc:
            return {}
        return {
            "ip": ip,
            "country": cc,
            "org": org[:256],
            "timezone": tz[:64],
        }

    @classmethod
    def probe_proxy_geo_live(cls, proxy_url: str, timeout: float = 4.0) -> dict[str, str]:
        """Probe live proxy egress IP, ISO country code, and ASN/ISP organization via `ipinfo.io` / `ipwho.is`."""
        from .transport_pipeline import normalize_proxy_url_for_remote_dns

        norm = validate_proxy_url(proxy_url)
        eff_proxy = normalize_proxy_url_for_remote_dns(norm) or norm
        endpoints = ("https://ipinfo.io/json", "https://ipwho.is/")
        hdrs = {"User-Agent": "curl/8.4.0", "Accept": "application/json"}
        partial: dict[str, str] = {}
        try:
            try:
                import primp

                client = primp.Client(
                    proxy=eff_proxy,
                    timeout=timeout,
                    cookie_store=False,
                    follow_redirects=False,
                )
                client.headers = {}
                try:
                    for endpoint in endpoints:
                        try:
                            resp = client.get(endpoint, headers=hdrs)
                            status = int(getattr(resp, "status_code", 0) or 0)
                            if status == 200:
                                parsed = cls._parse_geo_probe_payload(_read_probe_json(resp))
                                if parsed.get("country"):
                                    return parsed
                                if parsed and not partial:
                                    partial = parsed
                            else:
                                logger.debug(
                                    "Live proxy GeoIP/ASN probe %s returned HTTP %s for %s",
                                    endpoint,
                                    status,
                                    redact_proxy_url(norm),
                                )
                        except Exception as ep_exc:
                            logger.debug(
                                "Live proxy GeoIP/ASN probe %s failed for %s: %s",
                                endpoint,
                                redact_proxy_url(norm),
                                redact_proxy_url(str(ep_exc)),
                            )
                finally:
                    close_fn = getattr(client, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception as close_exc:
                            logger.debug("Closing GeoIP probe client failed: %s", redact_proxy_url(str(close_exc)))
            except ImportError:
                import requests  # type: ignore[import-untyped]

                with requests.Session() as sess:
                    sess.trust_env = False
                    for endpoint in endpoints:
                        try:
                            resp_req = sess.get(
                                endpoint,
                                headers=hdrs,
                                proxies={"http": eff_proxy, "https": eff_proxy},
                                timeout=timeout,
                                allow_redirects=False,
                            )
                            status = int(resp_req.status_code)
                            if status == 200:
                                parsed = cls._parse_geo_probe_payload(_read_probe_json(resp_req))
                                if parsed.get("country"):
                                    return parsed
                                if parsed and not partial:
                                    partial = parsed
                            else:
                                logger.debug(
                                    "Live proxy GeoIP/ASN probe %s returned HTTP %s for %s",
                                    endpoint,
                                    status,
                                    redact_proxy_url(norm),
                                )
                        except Exception as ep_exc:
                            logger.debug(
                                "Live proxy GeoIP/ASN probe %s failed for %s: %s",
                                endpoint,
                                redact_proxy_url(norm),
                                redact_proxy_url(str(ep_exc)),
                            )
            return partial
        except Exception as exc:
            logger.debug(
                "Live proxy GeoIP/ASN probe skipped/failed for %s: %s",
                redact_proxy_url(norm),
                redact_proxy_url(str(exc)),
            )
            return partial

    @staticmethod
    def _resolve_iana_tz_offset(
        live_tz: str,
        fallback_tz: str,
        fallback_offset: int,
        *,
        region: str = "",
    ) -> tuple[str, int]:
        if not live_tz or "/" not in live_tz:
            return fallback_tz, fallback_offset
        try:
            from datetime import datetime, timezone
            from zoneinfo import ZoneInfo

            off_td = datetime.now(timezone.utc).astimezone(ZoneInfo(live_tz)).utcoffset()
            if off_td is not None:
                region_key = (region or "").upper().strip()
                if region_key:
                    from .device_validator import _REGION_RULES

                    rule = _REGION_RULES.get(region_key)
                    if rule and not any(live_tz.startswith(p) for p in rule[1]):
                        return fallback_tz, fallback_offset
                return live_tz, int(off_td.total_seconds())
        except (KeyError, ValueError) as exc:
            logger.debug("Ignoring unrecognized IANA timezone %r from geo probe: %s", live_tz, exc)
        return fallback_tz, fallback_offset

    @classmethod
    def resolve_proxy_network_profile(
        cls,
        proxy_url: str | None,
        *,
        default_region: str = "US",
        network_mode: str | None = None,
        carrier_hint: str | None = None,
        probe_live: bool = False,
        timeout: float = 4.0,
    ) -> ProxyNetworkProfile:
        """Resolve complete `ProxyNetworkProfile` (country, carrier, MCC/MNC, radio access `ac`/`ac2`) from proxy."""
        from .transport_pipeline import extract_region_from_proxy_url

        reg = extract_region_from_proxy_url(proxy_url, default_region=default_region)
        egress_ip = ""
        asn_org = ""
        live_tz = ""
        url_blob = (proxy_url or "").strip()

        if url_blob:
            now_mono = time.monotonic()
            cache_key = cls._canonical_geo_cache_key(url_blob)
            cached_live: dict[str, str] | None = None
            with cls._GEO_PROBE_LOCK:
                hit = cls._GEO_PROBE_CACHE.get(cache_key)
                if hit is not None and (now_mono - hit[0]) < cls._GEO_CACHE_TTL_SEC:
                    cached_live = dict(hit[1])
            live: dict[str, str] = {}
            if cached_live is not None:
                live = cached_live
            elif probe_live:
                probed = cls.probe_proxy_geo_live(url_blob, timeout=timeout)
                cc_probed = probed.get("country", "") if isinstance(probed, dict) else ""
                if len(cc_probed) == 2 and cc_probed.isascii() and cc_probed.isalpha():
                    with cls._GEO_PROBE_LOCK:
                        if len(cls._GEO_PROBE_CACHE) >= cls._GEO_CACHE_MAX_ENTRIES:
                            expired_keys = [
                                k for k, v in cls._GEO_PROBE_CACHE.items()
                                if (now_mono - v[0]) >= cls._GEO_CACHE_TTL_SEC
                            ]
                            for k in expired_keys:
                                cls._GEO_PROBE_CACHE.pop(k, None)
                            if len(cls._GEO_PROBE_CACHE) >= cls._GEO_CACHE_MAX_ENTRIES:
                                oldest_key = next(iter(cls._GEO_PROBE_CACHE))
                                cls._GEO_PROBE_CACHE.pop(oldest_key, None)
                        cls._GEO_PROBE_CACHE[cache_key] = (now_mono, dict(probed))
                live = probed
            cc_live = live.get("country", "")
            if len(cc_live) == 2 and cc_live.isascii() and cc_live.isalpha():
                reg = cc_live.upper()
            egress_ip = live.get("ip", "")
            asn_org = live.get("org", "")
            live_tz = live.get("timezone", "")

        url_carrier_tokens = cls._extract_url_carrier_tokens(url_blob)
        combined_hint = " ".join(filter(None, [carrier_hint or "", asn_org, url_carrier_tokens]))
        if proxy_url and reg == (default_region or "US").upper() and combined_hint:
            low_hint = combined_hint.lower()
            for cand_reg, specs in MOBILE_CARRIERS_BY_REGION.items():
                if any(cls._spec_matches_hint(s, low_hint) for s in specs):
                    reg = cand_reg
                    break

        spec = cls.match_carrier_spec(reg, hint_text=combined_hint, seed_text=url_blob)

        if network_mode:
            net_mode, access, ac2 = cls.normalize_radio_mode(network_mode)
        else:
            net_mode, access, ac2 = cls.normalize_radio_mode(url_blob)
            # If URL specifies an explicit mobile carrier tag (e.g. carrier-viettel) and no wifi override, default to 4G/5G
            if net_mode == "wifi" and (cls._CARRIER_PARAM_RE.search(url_blob) or "mobile" in asn_org.lower()):
                net_mode, access, ac2 = ("cellular_4g", "4g", "lte")

        tz_name, tz_offset = cls._resolve_iana_tz_offset(
            live_tz, spec.tz_name, spec.tz_offset, region=spec.region
        )

        return ProxyNetworkProfile(
            region=spec.region,
            carrier=spec.carrier_name,
            mcc=spec.mcc,
            mnc=spec.mnc,
            mcc_mnc=spec.mcc_mnc,
            language=spec.language,
            tz_name=tz_name,
            tz_offset=tz_offset,
            network_mode=net_mode,
            access=access,
            ac2=ac2,
            egress_ip=egress_ip,
            asn_org=asn_org,
        )


def align_profile_with_proxy(
    profile: DeviceProfile,
    proxy_url: str | None,
    *,
    network_mode: str | None = None,
    carrier_hint: str | None = None,
    probe_live: bool = False,
) -> tuple[DeviceProfile, ProxyNetworkProfile]:
    """Synchronize a `DeviceProfile`'s removable SIM card (`mcc_mnc`, `carrier`, `sim_region`,
    `carrier_region`, `carrier_region_v2`, deterministic Luhn `sim_serial_iccid`), locale/timezone,
    and cellular/Wi-Fi radio mode (`access`, `ac2`) with the bound proxy while strictly preserving
    all physical Tier-1 silicon invariants (`openudid`, `imei`, `mac_address`, `hardware_serial`,
    `build_fingerprint`, `hardware_dna_hash`).
    """
    net_prof = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
        proxy_url,
        default_region=profile.region,
        network_mode=network_mode,
        carrier_hint=carrier_hint,
        probe_live=probe_live,
    )
    # Deterministically derive the SIM ICCID from (openudid + region + mcc_mnc) so the same device + carrier
    # always produces the exact same 20-digit ITU-T E.118 Luhn ICCID
    sim_seed = hashlib.sha256(
        f"{profile.openudid}:{net_prof.region}:{net_prof.mcc_mnc}".encode("utf-8")
    ).digest()
    sim_rng = _random.Random(int.from_bytes(sim_seed[:8], "big"))
    new_iccid = (
        profile.sim_serial_iccid
        if (
            profile.region.upper() == net_prof.region.upper()
            and profile.mcc_mnc == net_prof.mcc_mnc
            and profile.sim_serial_iccid
        )
        else generate_luhn_iccid(net_prof.region, net_prof.mcc_mnc, rng=sim_rng)
    )
    keep_tz = (
        profile.region.upper() == net_prof.region.upper()
        and not net_prof.egress_ip
        and bool(profile.tz_name)
    )
    aligned = replace(
        profile,
        region=net_prof.region,
        carrier_region=net_prof.region,
        sim_region=net_prof.region.lower(),
        carrier=net_prof.carrier,
        mcc_mnc=net_prof.mcc_mnc,
        carrier_region_v2=net_prof.mcc,
        language=net_prof.language,
        tz_name=profile.tz_name if keep_tz else net_prof.tz_name,
        tz_offset=profile.tz_offset if keep_tz else net_prof.tz_offset,
        sim_serial_iccid=new_iccid,
        access=net_prof.access,
        ac2=net_prof.ac2,
    )
    return aligned, net_prof


@dataclass(frozen=True, slots=True)
class ProxyRecord:
    """Persisted proxy entry in `proxy_pool`."""

    proxy_url: str
    region: str
    status: str = "active"
    bound_device_id: str | None = None
    last_checked_at: float = 0.0
    success_count: int = 0
    fail_count: int = 0
    network_mode: str = "wifi"
    carrier: str = ""
    mcc_mnc: str = ""


_SCHEME_SPLIT_RE: Final = re.compile(r"((?<![A-Za-z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{0,15}://)")
_CHUNK_USERINFO_RE: Final = re.compile(
    r"^[^\r\n]+@(?=(?:\[[0-9a-fA-F:]{1,45}\]|[A-Za-z0-9.-]+)(?::\d+)?(?![A-Za-z0-9.-]))"
)
_STANDALONE_SHORTHAND_RE: Final = re.compile(r"[A-Za-z0-9.-]+:\d+:[^:\s]+:.+")
_EMBEDDED_SHORTHAND_RE: Final = re.compile(
    r"(?<![A-Za-z0-9.:/@-])((?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,12}):\d{1,5}):[^:\s'\"]+:[^\s'\",;)>\]}]+"
)


def redact_proxy_url(proxy_url: str | None) -> str:
    if not proxy_url:
        return ""
    text = str(proxy_url)
    chunks = _SCHEME_SPLIT_RE.split(text)
    if len(chunks) > 1:
        for idx in range(2, len(chunks), 2):
            if "@" in chunks[idx]:
                chunks[idx] = _CHUNK_USERINFO_RE.sub("***:***@", chunks[idx], count=1)
        redacted = "".join(chunks)
    else:
        redacted = text
    stripped = redacted.strip()
    if "://" not in stripped and _STANDALONE_SHORTHAND_RE.fullmatch(stripped):
        parts = stripped.split(":", 3)
        return f"{parts[0]}:{parts[1]}:***:***"
    return _EMBEDDED_SHORTHAND_RE.sub(r"\1:***:***", redacted)


def validate_proxy_url(proxy_url: str) -> str:
    """Validate and normalize a proxy URL (`http://`, `https://`, `socks5://`, or shorthand `host:port:user:pass`)."""
    from .transport_pipeline import normalize_proxy_url_for_remote_dns

    clean = proxy_url.strip()
    if not clean:
        raise ValueError("Proxy URL cannot be empty")
    raw = (normalize_proxy_url_for_remote_dns(clean) or "") if "://" not in clean else clean
    if "://" in raw:
        scheme, rest = raw.split("://", 1)
        if "@" in rest:
            userinfo, hostpart = rest.rsplit("@", 1)
            if ":" in userinfo and re.match(r"^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):\d+", hostpart):
                user_raw, pass_raw = userinfo.split(":", 1)
                user_enc = urllib.parse.quote(urllib.parse.unquote(user_raw), safe="")
                pass_enc = urllib.parse.quote(urllib.parse.unquote(pass_raw), safe="")
                raw = f"{scheme}://{user_enc}:{pass_enc}@{hostpart}"
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in _ALLOWED_PROXY_SCHEMES:
        raise ValueError(
            f"Unsupported proxy scheme {parsed.scheme!r} in {redact_proxy_url(clean)!r}; "
            f"expected one of {sorted(_ALLOWED_PROXY_SCHEMES)}"
        )
    try:
        port_val = parsed.port
    except ValueError as exc:
        raise ValueError(f"Proxy URL has invalid port: {redact_proxy_url(clean)!r}") from exc
    if not parsed.hostname or not port_val:
        raise ValueError(f"Proxy URL must include hostname and port: {redact_proxy_url(clean)!r}")
    return raw


class ProxyBinding:
    """Manages 1-to-1 device↔proxy binding and regional consistency in SQLite."""

    def __init__(self, store: DeviceStore) -> None:
        self._store = store
        self._init_proxy_table()

    def _init_proxy_table(self) -> None:
        with self._store._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS proxy_pool (
                    proxy_url TEXT PRIMARY KEY,
                    region TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    bound_device_id TEXT,
                    last_checked_at REAL NOT NULL DEFAULT 0,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    fail_count INTEGER NOT NULL DEFAULT 0,
                    network_mode TEXT NOT NULL DEFAULT 'wifi',
                    carrier TEXT NOT NULL DEFAULT '',
                    mcc_mnc TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_proxy_region_status "
                "ON proxy_pool(region, status, bound_device_id)"
            )
            existing = {r[1] for r in conn.execute("PRAGMA table_info(proxy_pool)")}
            for col, typedef in (
                ("network_mode", "TEXT NOT NULL DEFAULT 'wifi'"),
                ("carrier", "TEXT NOT NULL DEFAULT ''"),
                ("mcc_mnc", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col not in existing:
                    conn.execute(f"ALTER TABLE proxy_pool ADD COLUMN {col} {typedef}")

    def register_proxy(
        self,
        proxy_url: str,
        region: str | None = None,
        *,
        status: str = "active",
        network_mode: str | None = None,
        carrier_hint: str | None = None,
    ) -> ProxyRecord:
        """Add or update a proxy in the pool with automatic carrier & mobile radio detection."""
        norm = validate_proxy_url(proxy_url)
        net_prof = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
            norm,
            default_region=region or "US",
            network_mode=network_mode,
            carrier_hint=carrier_hint,
        )
        reg = (region or net_prof.region).upper()
        with self._store._conn() as conn:
            conn.execute(
                """
                INSERT INTO proxy_pool (proxy_url, region, status, network_mode, carrier, mcc_mnc)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(proxy_url) DO UPDATE SET
                    region = excluded.region,
                    status = excluded.status,
                    network_mode = excluded.network_mode,
                    carrier = excluded.carrier,
                    mcc_mnc = excluded.mcc_mnc
                """,
                (norm, reg, status, net_prof.network_mode, net_prof.carrier, net_prof.mcc_mnc),
            )
            row = conn.execute(
                "SELECT * FROM proxy_pool WHERE proxy_url = ?", (norm,)
            ).fetchone()
        return self._row_to_record(row)

    def bind(
        self,
        device_id: str,
        proxy_url: str,
        *,
        expected_region: str | None = None,
        allow_shared: bool = False,
        sync_hardware: bool = True,
        network_mode: str | None = None,
        carrier_hint: str | None = None,
        probe_live: bool = False,
    ) -> ProxyRecord:
        """Bind a proxy 1-to-1 to a device, validate regional match, and synchronize SIM/mobile network DNA."""
        norm = validate_proxy_url(proxy_url)
        dev = self._store.get(device_id)
        if dev is None:
            raise DeviceStoreError(f"Cannot bind proxy to unknown device_id: {device_id}")

        aligned_prof, net_prof = align_profile_with_proxy(
            dev.profile,
            norm,
            network_mode=network_mode,
            carrier_hint=carrier_hint,
            probe_live=probe_live,
        )
        target_region = (expected_region or (aligned_prof.region if sync_hardware else dev.profile.region)).upper()
        if not sync_hardware and target_region != dev.profile.region.upper():
            raise ValueError(
                f"Proxy region {target_region} mismatches device region {dev.profile.region}"
            )

        with self._store._conn() as conn:
            row = conn.execute(
                "SELECT * FROM proxy_pool WHERE proxy_url = ?", (norm,)
            ).fetchone()
            if row is not None:
                existing_owner = row["bound_device_id"]
                if existing_owner and existing_owner != device_id and not allow_shared:
                    raise ValueError(
                        f"1-Device-1-Proxy violation: proxy {redact_proxy_url(norm)} already bound to {existing_owner}"
                    )
                if row["region"].upper() != target_region and existing_owner != device_id and not allow_shared:
                    raise ValueError(
                        f"Proxy {redact_proxy_url(norm)} is registered for region {row['region']}, "
                        f"cannot bind to {target_region} device {device_id}"
                    )
                conn.execute(
                    """
                    UPDATE proxy_pool
                    SET region = ?, bound_device_id = ?, status = 'active', network_mode = ?, carrier = ?, mcc_mnc = ?
                    WHERE proxy_url = ?
                    """,
                    (target_region, device_id, net_prof.network_mode, net_prof.carrier, net_prof.mcc_mnc, norm),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO proxy_pool (proxy_url, region, status, bound_device_id, network_mode, carrier, mcc_mnc)
                    VALUES (?, ?, 'active', ?, ?, ?, ?)
                    """,
                    (norm, target_region, device_id, net_prof.network_mode, net_prof.carrier, net_prof.mcc_mnc),
                )

            if sync_hardware:
                conn.execute(
                    "UPDATE devices SET proxy = ?, region = ?, profile_json = ? WHERE device_id = ?",
                    (
                        norm,
                        aligned_prof.region,
                        json.dumps(asdict(aligned_prof), separators=(",", ":")),
                        device_id,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE devices SET proxy = ? WHERE device_id = ?",
                    (norm, device_id),
                )
            updated = conn.execute(
                "SELECT * FROM proxy_pool WHERE proxy_url = ?", (norm,)
            ).fetchone()

        return self._row_to_record(updated)

    def get_proxy(self, device_id: str) -> str | None:
        """Return the proxy bound to `device_id`, if any."""
        dev = self._store.get(device_id)
        return dev.proxy if dev else None

    def allocate_free_proxy(self, device_id: str, region: str | None = None) -> ProxyRecord | None:
        """Pick an unbound active proxy matching the device's region and bind it."""
        dev = self._store.get(device_id)
        if dev is None:
            raise DeviceStoreError(f"Unknown device_id: {device_id}")
        reg = (region or dev.profile.region).upper()
        with self._store._conn() as conn:
            row = conn.execute(
                """
                SELECT proxy_url FROM proxy_pool
                WHERE region = ? AND status = 'active' AND (bound_device_id IS NULL OR bound_device_id = '')
                ORDER BY fail_count ASC, success_count DESC
                LIMIT 1
                """,
                (reg,),
            ).fetchone()
        if row is None:
            return None
        return self.bind(device_id, row["proxy_url"], expected_region=reg)

    def rotate_proxy(
        self,
        device_id: str,
        new_proxy_url: str,
        *,
        trust_penalty: int = -15,
    ) -> ProxyRecord:
        """Rotate a device's proxy, releasing the old binding and recording a trust penalty."""
        norm = validate_proxy_url(new_proxy_url)
        dev = self._store.get(device_id)
        if dev is None:
            raise DeviceStoreError(f"Unknown device_id: {device_id}")

        old_proxy = dev.proxy
        with self._store._conn() as conn:
            if old_proxy:
                conn.execute(
                    "UPDATE proxy_pool SET bound_device_id = NULL WHERE proxy_url = ? AND bound_device_id = ?",
                    (old_proxy, device_id),
                )

        rec = self.bind(device_id, norm, expected_region=dev.profile.region)
        if old_proxy and old_proxy != norm and trust_penalty != 0:
            safe_old = redact_proxy_url(old_proxy)
            safe_new = redact_proxy_url(norm)
            self._store.update_trust(
                device_id,
                delta=trust_penalty,
                event="proxy_rotated",
                event_data={"old_proxy": safe_old, "new_proxy": safe_new},
            )
            logger.info(
                "Rotated proxy for device=%s (%s -> %s), trust delta=%d",
                device_id, safe_old, safe_new, trust_penalty,
            )
        return rec

    def record_outcome(self, proxy_url: str, *, ok: bool, checked_at: float | None = None) -> None:
        """Increment success/fail counter for a proxy."""
        import time

        ts = checked_at if checked_at is not None else time.time()
        norm = validate_proxy_url(proxy_url)
        col = "success_count" if ok else "fail_count"
        with self._store._conn() as conn:
            conn.execute(
                f"UPDATE proxy_pool SET {col} = {col} + 1, last_checked_at = ? WHERE proxy_url = ?",
                (ts, norm),
            )

    def validate_proxy_region(
        self,
        proxy_url: str,
        expected_region: str,
        *,
        probe_online: bool = False,
        timeout: float = 5.0,
    ) -> bool:
        """Check whether proxy matches `expected_region` in pool metadata or via optional GeoIP probe."""
        norm = validate_proxy_url(proxy_url)
        exp = expected_region.upper()
        with self._store._conn() as conn:
            row = conn.execute(
                "SELECT region FROM proxy_pool WHERE proxy_url = ?", (norm,)
            ).fetchone()
        if row is not None and row["region"].upper() != exp:
            return False

        if not probe_online:
            return True

        try:
            handler = urllib.request.ProxyHandler({"http": norm, "https": norm})
            opener = urllib.request.build_opener(handler, _NoRedirectHandler())
            with opener.open("https://ipinfo.io/json", timeout=timeout) as resp:
                data: dict[str, Any] = _parse_bounded_json_bytes(resp.read(_GEO_PROBE_MAX_BYTES + 1))
                country = str(data.get("country", "")).upper()
                ok = country == exp
                self.record_outcome(norm, ok=ok)
                return ok
        except Exception as exc:
            logger.warning(
                "Online proxy geo check failed for %s: %s",
                redact_proxy_url(norm),
                redact_proxy_url(str(exc)),
            )
            self.record_outcome(norm, ok=False)
            return False

    def list_proxies(self, region: str | None = None) -> list[ProxyRecord]:
        with self._store._conn() as conn:
            if region:
                rows = conn.execute(
                    "SELECT * FROM proxy_pool WHERE region = ? ORDER BY proxy_url",
                    (region.upper(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM proxy_pool ORDER BY region, proxy_url"
                ).fetchall()
        return [self._row_to_record(r) for r in rows]

    @staticmethod
    def _row_to_record(row: Any) -> ProxyRecord:
        keys = set(row.keys()) if hasattr(row, "keys") else set()
        return ProxyRecord(
            proxy_url=row["proxy_url"],
            region=row["region"],
            status=row["status"],
            bound_device_id=row["bound_device_id"],
            last_checked_at=float(row["last_checked_at"] or 0.0),
            success_count=int(row["success_count"] or 0),
            fail_count=int(row["fail_count"] or 0),
            network_mode=(row["network_mode"] if "network_mode" in keys else "wifi") or "wifi",
            carrier=(row["carrier"] if "carrier" in keys else "") or "",
            mcc_mnc=(row["mcc_mnc"] if "mcc_mnc" in keys else "") or "",
        )
