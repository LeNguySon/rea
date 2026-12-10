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
import json
import logging
import random as _random
import re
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
        candidates = MOBILE_CARRIERS_BY_REGION.get(reg)
        blob = (hint_text or "").lower()
        if blob and candidates:
            # First search target region's carriers
            for spec in candidates:
                if spec.carrier_name.lower() in blob or any(k in blob for k in spec.asn_keywords):
                    return spec
            # Next check if hint explicitly names a carrier from another known region
            for reg_specs in MOBILE_CARRIERS_BY_REGION.values():
                for spec in reg_specs:
                    if any(k in blob for k in spec.asn_keywords) or spec.carrier_name.lower() in blob:
                        if spec.region == reg:
                            return spec
        if candidates:
            return candidates[0]
        fallback_base = MOBILE_CARRIERS_BY_REGION["GB"][0] if reg in {"IE", "BE", "SE", "CH", "AT", "PT", "DK", "NO", "FI", "RO", "CZ"} else MOBILE_CARRIERS_BY_REGION["US"][0]
        return replace(fallback_base, region=reg)

    @classmethod
    def probe_proxy_geo_live(cls, proxy_url: str, timeout: float = 4.0) -> dict[str, str]:
        """Probe live proxy egress IP, ISO country code, and ASN/ISP organization via `ipinfo.io/json`."""
        norm = validate_proxy_url(proxy_url)
        try:
            data: dict[str, Any]
            if norm.lower().startswith("socks5"):
                from .transport_pipeline import normalize_proxy_url_for_remote_dns

                socks_url = normalize_proxy_url_for_remote_dns(norm)
                try:
                    import primp

                    client = primp.Client(proxy=socks_url, timeout=timeout, cookie_store=False)
                    client.headers = {}
                    resp = client.get("https://ipinfo.io/json", headers={"User-Agent": "curl/8.4.0"})
                    data = resp.json()
                except Exception:
                    import requests  # type: ignore[import-untyped]

                    resp = requests.get(
                        "https://ipinfo.io/json",
                        headers={"User-Agent": "curl/8.4.0"},
                        proxies={"http": socks_url, "https": socks_url},
                        timeout=timeout,
                    )
                    data = resp.json()
            else:
                handler = urllib.request.ProxyHandler({"http": norm, "https": norm})
                opener = urllib.request.build_opener(handler)
                req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": "curl/8.4.0"})
                with opener.open(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return {
                "ip": str(data.get("ip", "")).strip(),
                "country": str(data.get("country", "")).strip().upper(),
                "org": str(data.get("org", "")).strip(),
                "timezone": str(data.get("timezone", "")).strip(),
            }
        except Exception as exc:
            logger.debug("Live proxy GeoIP/ASN probe skipped/failed for %s: %s", norm, exc)
            return {}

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
        url_blob = (proxy_url or "").strip()

        if probe_live and url_blob:
            live = cls.probe_proxy_geo_live(url_blob, timeout=timeout)
            if live.get("country") and len(live["country"]) == 2:
                reg = live["country"]
            egress_ip = live.get("ip", "")
            asn_org = live.get("org", "")

        combined_hint = " ".join(filter(None, [carrier_hint or "", asn_org, url_blob]))
        # If carrier hint in URL explicitly identifies a Vietnamese/US/etc. carrier while default_region was generic,
        # also allow carrier token in URL to refine region when URL had no country tag
        if proxy_url and reg == (default_region or "US").upper():
            low_hint = combined_hint.lower()
            for cand_reg, specs in MOBILE_CARRIERS_BY_REGION.items():
                if any(any(k in low_hint for k in s.asn_keywords) for s in specs):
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

        return ProxyNetworkProfile(
            region=spec.region,
            carrier=spec.carrier_name,
            mcc=spec.mcc,
            mnc=spec.mnc,
            mcc_mnc=spec.mcc_mnc,
            language=spec.language,
            tz_name=spec.tz_name,
            tz_offset=spec.tz_offset,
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
    aligned = replace(
        profile,
        region=net_prof.region,
        carrier_region=net_prof.region,
        sim_region=net_prof.region.lower(),
        carrier=net_prof.carrier,
        mcc_mnc=net_prof.mcc_mnc,
        carrier_region_v2=net_prof.mcc,
        language=net_prof.language,
        tz_name=net_prof.tz_name,
        tz_offset=net_prof.tz_offset,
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


def redact_proxy_url(proxy_url: str | None) -> str:
    if not proxy_url:
        return ""
    return re.sub(r"://[^/@]+@", "://***:***@", str(proxy_url))


def validate_proxy_url(proxy_url: str) -> str:
    """Validate and normalize a proxy URL (`http://`, `https://`, `socks5://`, or shorthand `host:port:user:pass`)."""
    from .transport_pipeline import normalize_proxy_url_for_remote_dns

    clean = proxy_url.strip()
    if not clean:
        raise ValueError("Proxy URL cannot be empty")
    raw = (normalize_proxy_url_for_remote_dns(clean) or "") if "://" not in clean else clean
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in _ALLOWED_PROXY_SCHEMES:
        raise ValueError(
            f"Unsupported proxy scheme {parsed.scheme!r} in {redact_proxy_url(raw)!r}; "
            f"expected one of {sorted(_ALLOWED_PROXY_SCHEMES)}"
        )
    if not parsed.hostname or not parsed.port:
        raise ValueError(f"Proxy URL must include hostname and port: {redact_proxy_url(raw)!r}")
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
                if row["region"].upper() != target_region:
                    raise ValueError(
                        f"Proxy {norm} is registered for region {row['region']}, "
                        f"cannot bind to {target_region} device {device_id}"
                    )
                existing_owner = row["bound_device_id"]
                if existing_owner and existing_owner != device_id and not allow_shared:
                    raise ValueError(
                        f"1-Device-1-Proxy violation: proxy {redact_proxy_url(norm)} already bound to {existing_owner}"
                    )
                conn.execute(
                    """
                    UPDATE proxy_pool
                    SET bound_device_id = ?, status = 'active', network_mode = ?, carrier = ?, mcc_mnc = ?
                    WHERE proxy_url = ?
                    """,
                    (device_id, net_prof.network_mode, net_prof.carrier, net_prof.mcc_mnc, norm),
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
            opener = urllib.request.build_opener(handler)
            with opener.open("https://ipinfo.io/json", timeout=timeout) as resp:
                data: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
                country = str(data.get("country", "")).upper()
                ok = country == exp
                self.record_outcome(norm, ok=ok)
                return ok
        except Exception as exc:
            logger.warning("Online proxy geo check failed for %s: %s", redact_proxy_url(norm), exc)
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
