"""OFAC Sanctions & RDAP Domain Compliance Enricher.

Screens entity/person names and cryptocurrency wallets against the live
US Treasury OFAC SDN list (`https://www.treasury.gov/ofac/downloads/sdn.csv`)
with exact + fuzzy token matching and confidence scores, AND enriches domains
via the live IANA RDAP DNS bootstrap (`https://data.iana.org/rdap/dns.json`).

Works both as an Apify Store Pay-Per-Event (PPE) Actor (using the `apify` SDK)
and standalone locally without requiring the `apify` package or any paid API keys.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import difflib
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OFAC_SDN_CSV_URL = "https://www.treasury.gov/ofac/downloads/sdn.csv"
IANA_RDAP_DNS_URL = "https://data.iana.org/rdap/dns.json"
USER_AGENT = "apify-ofac-rdap-compliance/1.0 (+https://github.com/hpower2/apify-ofac-rdap-compliance)"

WALLET_REGEX = re.compile(
    r"Digital Currency Address\s*-\s*([A-Za-z0-9_-]+)\s+([A-Za-z0-9]{20,128})",
    re.IGNORECASE,
)
NON_ALNUM_REGEX = re.compile(r"[^a-z0-9\s]+")
WHITESPACE_REGEX = re.compile(r"\s+")


def log(message: str) -> None:
    """Emit a timestamped, unbuffered log line."""
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {message}", flush=True)


def normalize_name(text: str) -> str:
    """Lowercase, strip punctuation, and collapse whitespace for name matching."""
    cleaned = NON_ALNUM_REGEX.sub(" ", text.lower())
    return WHITESPACE_REGEX.sub(" ", cleaned).strip()


def tokenize_name(normalized: str) -> set[str]:
    """Return meaningful tokens (>= 2 chars) for inverted-index pre-filtering."""
    return {tok for tok in normalized.split(" ") if len(tok) >= 2}


def clean_ofac_field(val: str | None) -> str:
    if not val:
        return ""
    stripped = val.strip()
    return "" if stripped == "-0-" else stripped


@dataclass(frozen=True)
class SdnEntry:
    ent_num: str
    sdn_name: str
    normalized_name: str
    tokens: frozenset[str]
    sdn_type: str
    program: str
    remarks: str


class OfacSdnIndex:
    """In-memory index over the US Treasury OFAC SDN list (names + crypto wallets)."""

    def __init__(self, entries: list[SdnEntry]) -> None:
        self.entries = entries
        self.exact_name_map: dict[str, list[SdnEntry]] = defaultdict(list)
        self.token_index: dict[str, list[int]] = defaultdict(list)
        self.wallet_map: dict[str, list[dict[str, str]]] = defaultdict(list)

        for idx, entry in enumerate(entries):
            if entry.normalized_name:
                self.exact_name_map[entry.normalized_name].append(entry)
                for tok in entry.tokens:
                    self.token_index[tok].append(idx)

            if entry.remarks:
                for chain, addr in WALLET_REGEX.findall(entry.remarks):
                    self.wallet_map[addr.lower()].append(
                        {
                            "ent_num": entry.ent_num,
                            "sdn_name": entry.sdn_name,
                            "sdn_type": entry.sdn_type,
                            "program": entry.program,
                            "currency": chain.upper(),
                            "address": addr,
                        }
                    )

    @classmethod
    def from_csv_text(cls, csv_text: str) -> "OfacSdnIndex":
        entries: list[SdnEntry] = []
        reader = csv.reader(io.StringIO(csv_text))
        for row in reader:
            if len(row) < 4:
                continue
            ent_num = clean_ofac_field(row[0])
            sdn_name = clean_ofac_field(row[1])
            if not sdn_name:
                continue
            sdn_type = clean_ofac_field(row[2]) or "entity"
            program = clean_ofac_field(row[3])
            remarks = clean_ofac_field(row[11]) if len(row) > 11 else ""
            norm = normalize_name(sdn_name)
            entries.append(
                SdnEntry(
                    ent_num=ent_num,
                    sdn_name=sdn_name,
                    normalized_name=norm,
                    tokens=frozenset(tokenize_name(norm)),
                    sdn_type=sdn_type,
                    program=program,
                    remarks=remarks,
                )
            )
        return cls(entries)

    def screen_entity(
        self,
        query: str,
        fuzzy_threshold: float = 0.82,
        max_matches: int = 5,
    ) -> dict[str, Any]:
        """Screen a single entity or person name against the SDN index."""
        norm_query = normalize_name(query)
        checked_at = datetime.now(timezone.utc).isoformat()
        if not norm_query:
            return {
                "check_type": "OFAC_ENTITY",
                "input": query,
                "matched": False,
                "risk_level": "CLEAR",
                "highest_confidence": 0.0,
                "match_count": 0,
                "matches": [],
                "checked_at": checked_at,
            }

        matches: list[dict[str, Any]] = []
        seen_ent_nums: set[str] = set()

        # 1. Exact normalized match
        for entry in self.exact_name_map.get(norm_query, []):
            seen_ent_nums.add(entry.ent_num)
            matches.append(
                {
                    "ent_num": entry.ent_num,
                    "sdn_name": entry.sdn_name,
                    "sdn_type": entry.sdn_type,
                    "program": entry.program,
                    "match_type": "EXACT",
                    "confidence": 1.0,
                    "remarks": entry.remarks[:300],
                }
            )

        # 2. Candidate pre-filter via token inverted index
        query_tokens = tokenize_name(norm_query)
        candidate_indices: set[int] = set()
        for tok in query_tokens:
            candidate_indices.update(self.token_index.get(tok, ()))

        for idx in candidate_indices:
            entry = self.entries[idx]
            if entry.ent_num in seen_ent_nums:
                continue

            # Token Jaccard + SequenceMatcher blend
            seq_ratio = difflib.SequenceMatcher(None, norm_query, entry.normalized_name).ratio()
            token_union = query_tokens | entry.tokens
            token_jaccard = len(query_tokens & entry.tokens) / len(token_union) if token_union else 0.0
            token_containment = (
                len(query_tokens & entry.tokens) / min(len(query_tokens), len(entry.tokens))
                if query_tokens and entry.tokens
                else 0.0
            )
            # Weighted score favoring exact token overlap + sequence similarity
            score = round(max(seq_ratio, 0.55 * seq_ratio + 0.25 * token_jaccard + 0.20 * token_containment), 4)

            if score >= fuzzy_threshold:
                seen_ent_nums.add(entry.ent_num)
                matches.append(
                    {
                        "ent_num": entry.ent_num,
                        "sdn_name": entry.sdn_name,
                        "sdn_type": entry.sdn_type,
                        "program": entry.program,
                        "match_type": "FUZZY",
                        "confidence": score,
                        "remarks": entry.remarks[:300],
                    }
                )

        matches.sort(key=lambda m: m["confidence"], reverse=True)
        top_matches = matches[:max_matches]
        top_conf = top_matches[0]["confidence"] if top_matches else 0.0

        if not top_matches:
            risk_level = "CLEAR"
        elif top_conf >= 0.95 or top_matches[0]["match_type"] == "EXACT":
            risk_level = "CRITICAL"
        elif top_conf >= 0.88:
            risk_level = "HIGH"
        else:
            risk_level = "MEDIUM"

        return {
            "check_type": "OFAC_ENTITY",
            "input": query,
            "matched": bool(top_matches),
            "risk_level": risk_level,
            "highest_confidence": top_conf,
            "match_count": len(top_matches),
            "matches": top_matches,
            "checked_at": checked_at,
        }

    def screen_wallet(self, wallet_address: str) -> dict[str, Any]:
        """Screen a cryptocurrency wallet address against OFAC SDN remarks."""
        cleaned = wallet_address.strip()
        checked_at = datetime.now(timezone.utc).isoformat()
        hits = self.wallet_map.get(cleaned.lower(), [])
        matches = [
            {
                **hit,
                "match_type": "EXACT_WALLET",
                "confidence": 1.0,
            }
            for hit in hits
        ]
        return {
            "check_type": "OFAC_WALLET",
            "input": cleaned,
            "matched": bool(matches),
            "risk_level": "CRITICAL" if matches else "CLEAR",
            "highest_confidence": 1.0 if matches else 0.0,
            "match_count": len(matches),
            "matches": matches,
            "checked_at": checked_at,
        }


def _http_get_bytes(url: str, accept: str = "*/*", timeout: int = 30, retries: int = 3) -> bytes:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            log(f"GET {url} (attempt {attempt}/{retries})")
            req = urllib.request.Request(
                url,
                headers={"User-Agent": USER_AGENT, "Accept": accept},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
                log(f"Received {len(data)} bytes from {url} (HTTP {resp.status})")
                return data
        except (urllib.error.URLError, TimeoutError) as exc:
            last_err = exc
            log(f"Attempt {attempt}/{retries} failed for {url}: {exc}")
            if attempt < retries:
                time.sleep(min(2.0 * attempt, 5.0))
    raise RuntimeError(f"HTTP GET failed for {url} after {retries} attempts: {last_err}")


def fetch_ofac_sdn_index(timeout: int = 35) -> OfacSdnIndex:
    """Download and index the live US Treasury OFAC SDN CSV."""
    raw_bytes = _http_get_bytes(OFAC_SDN_CSV_URL, accept="text/csv,*/*", timeout=timeout)
    csv_text = raw_bytes.decode("utf-8", errors="replace")
    index = OfacSdnIndex.from_csv_text(csv_text)
    log(
        f"Indexed {len(index.entries)} OFAC SDN entries and "
        f"{len(index.wallet_map)} unique sanctioned crypto wallets"
    )
    return index


def fetch_iana_rdap_bootstrap(timeout: int = 20) -> dict[str, str]:
    """Download the live IANA RDAP DNS bootstrap and map TLD -> RDAP base URL."""
    raw_bytes = _http_get_bytes(IANA_RDAP_DNS_URL, accept="application/json", timeout=timeout)
    payload = json.loads(raw_bytes.decode("utf-8"))
    tld_map: dict[str, str] = {}
    for entry in payload.get("services", []):
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if not urls:
            continue
        base_url = str(urls[0]).rstrip("/")
        for tld in tlds:
            tld_map[str(tld).lower().lstrip(".")] = base_url
    log(f"Loaded IANA RDAP bootstrap with {len(tld_map)} TLDs")
    return tld_map


def normalize_domain(raw_domain: str) -> str:
    """Extract a clean lowercase domain name from a URL or raw hostname."""
    text = raw_domain.strip().lower()
    if "://" in text:
        parsed = urllib.parse.urlparse(text)
        text = parsed.netloc or parsed.path
    text = text.split("/")[0].split(":")[0].strip(".")
    if text.startswith("www."):
        text = text[4:]
    return text


def _extract_vcard_fn(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                return str(prop[3]).strip()
    return None


def _parse_iso_datetime(date_str: str | None) -> datetime | None:
    if not date_str:
        return None
    try:
        cleaned = date_str.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def parse_rdap_domain_response(
    domain: str,
    tld: str,
    rdap_server: str,
    payload: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Parse an RDAP domain JSON response into a structured compliance record."""
    now_dt = now or datetime.now(timezone.utc)
    checked_at = now_dt.isoformat()

    registrar: str | None = None
    iana_registrar_id: str | None = None
    for entity in payload.get("entities", []):
        roles = [str(r).lower() for r in entity.get("roles", [])]
        if "registrar" in roles:
            registrar = _extract_vcard_fn(entity) or entity.get("handle")
            for pub_id in entity.get("publicIds", []):
                if "iana" in str(pub_id.get("type", "")).lower():
                    iana_registrar_id = str(pub_id.get("identifier"))
            if not iana_registrar_id and entity.get("handle"):
                iana_registrar_id = str(entity.get("handle"))
            break

    created_at: str | None = None
    expires_at: str | None = None
    last_changed_at: str | None = None
    for event in payload.get("events", []):
        action = str(event.get("eventAction", "")).lower()
        event_date = event.get("eventDate")
        if action == "registration":
            created_at = event_date
        elif action == "expiration":
            expires_at = event_date
        elif action in ("last changed", "last update"):
            last_changed_at = event_date

    created_dt = _parse_iso_datetime(created_at)
    expires_dt = _parse_iso_datetime(expires_at)
    domain_age_days = max(0, (now_dt - created_dt).days) if created_dt else None
    days_until_expiry = (expires_dt - now_dt).days if expires_dt else None

    statuses = [str(s) for s in payload.get("status", [])]
    status_lower = " ".join(s.lower() for s in statuses)
    nameservers = [
        str(ns.get("ldhName")).lower()
        for ns in payload.get("nameservers", [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    secure_dns = payload.get("secureDNS") or {}
    dnssec_signed = bool(secure_dns.get("delegationSigned", False))

    flags: list[str] = []
    if domain_age_days is not None and domain_age_days < 90:
        flags.append("NEWLY_REGISTERED_DOMAIN")
    if days_until_expiry is not None and days_until_expiry < 30:
        flags.append("EXPIRING_SOON")
    if "transfer prohibited" not in status_lower:
        flags.append("NO_TRANSFER_LOCK")
    if any(k in status_lower for k in ("client hold", "server hold", "redemption", "pending delete")):
        flags.append("SUSPENDED_OR_HOLD")

    if "SUSPENDED_OR_HOLD" in flags or "NEWLY_REGISTERED_DOMAIN" in flags:
        risk_level = "HIGH"
    elif "EXPIRING_SOON" in flags or "NO_TRANSFER_LOCK" in flags:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "check_type": "RDAP_DOMAIN",
        "input": domain,
        "domain": str(payload.get("ldhName") or domain).lower(),
        "tld": tld,
        "rdap_server": rdap_server,
        "registrar": registrar,
        "iana_registrar_id": iana_registrar_id,
        "created_at": created_at,
        "expires_at": expires_at,
        "last_changed_at": last_changed_at,
        "domain_age_days": domain_age_days,
        "days_until_expiry": days_until_expiry,
        "status": statuses,
        "nameservers": nameservers,
        "dnssec_signed": dnssec_signed,
        "compliance_flags": flags,
        "risk_level": risk_level,
        "checked_at": checked_at,
    }


def enrich_domain_rdap(raw_domain: str, tld_map: dict[str, str], timeout: int = 20) -> dict[str, Any]:
    """Look up a domain using the IANA RDAP bootstrap map."""
    domain = normalize_domain(raw_domain)
    checked_at = datetime.now(timezone.utc).isoformat()
    if "." not in domain:
        return {
            "check_type": "RDAP_DOMAIN",
            "input": raw_domain,
            "domain": domain,
            "error": "Invalid domain name (missing TLD)",
            "risk_level": "ERROR",
            "checked_at": checked_at,
        }

    tld = domain.rsplit(".", 1)[-1]
    rdap_base = tld_map.get(tld)
    if not rdap_base:
        return {
            "check_type": "RDAP_DOMAIN",
            "input": raw_domain,
            "domain": domain,
            "tld": tld,
            "error": f"No authoritative RDAP server listed in IANA bootstrap for TLD '.{tld}'",
            "risk_level": "ERROR",
            "checked_at": checked_at,
        }

    query_url = f"{rdap_base}/domain/{urllib.parse.quote(domain)}"
    try:
        raw_bytes = _http_get_bytes(
            query_url,
            accept="application/rdap+json, application/json",
            timeout=timeout,
            retries=2,
        )
        payload = json.loads(raw_bytes.decode("utf-8"))
        return parse_rdap_domain_response(
            domain=domain,
            tld=tld,
            rdap_server=rdap_base,
            payload=payload,
        )
    except Exception as exc:
        return {
            "check_type": "RDAP_DOMAIN",
            "input": raw_domain,
            "domain": domain,
            "tld": tld,
            "rdap_server": rdap_base,
            "error": str(exc),
            "risk_level": "ERROR",
            "checked_at": checked_at,
        }


def run_compliance_checks(actor_input: dict[str, Any]) -> list[dict[str, Any]]:
    """Run OFAC entity/wallet screening and IANA RDAP domain enrichment."""
    entities = [str(e).strip() for e in (actor_input.get("entities") or []) if str(e).strip()]
    wallets = [str(w).strip() for w in (actor_input.get("wallets") or []) if str(w).strip()]
    domains = [str(d).strip() for d in (actor_input.get("domains") or []) if str(d).strip()]
    fuzzy_threshold = max(0.5, min(1.0, float(actor_input.get("fuzzyThreshold", 0.82))))
    max_matches = max(1, min(25, int(actor_input.get("maxMatchesPerEntity", 5))))

    log(
        f"Starting compliance run: entities={len(entities)}, wallets={len(wallets)}, "
        f"domains={len(domains)}, fuzzyThreshold={fuzzy_threshold}"
    )

    results: list[dict[str, Any]] = []

    if entities or wallets:
        sdn_index = fetch_ofac_sdn_index()
        for ent in entities:
            res = sdn_index.screen_entity(
                ent,
                fuzzy_threshold=fuzzy_threshold,
                max_matches=max_matches,
            )
            log(f"OFAC entity '{ent}': risk={res['risk_level']} matches={res['match_count']}")
            results.append(res)

        for wallet in wallets:
            res = sdn_index.screen_wallet(wallet)
            log(f"OFAC wallet '{wallet}': risk={res['risk_level']} matches={res['match_count']}")
            results.append(res)

    if domains:
        tld_map = fetch_iana_rdap_bootstrap()
        for dom in domains:
            res = enrich_domain_rdap(dom, tld_map)
            log(f"RDAP domain '{dom}': risk={res['risk_level']} registrar={res.get('registrar')}")
            results.append(res)

    log(f"Compliance run complete: {len(results)} total checks produced")
    return results


class _LocalActorAdapter:
    """Fallback adapter allowing standalone local runs without the `apify` package."""

    def __init__(self, local_input: dict[str, Any] | None = None) -> None:
        self._input = local_input or {}
        self.charges: list[dict[str, Any]] = []
        self.dataset: list[dict[str, Any]] = []
        self.kv_store: dict[str, Any] = {}

    async def __aenter__(self) -> "_LocalActorAdapter":
        log("Running in standalone local mode (apify SDK not active)")
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        out_dir = Path("storage/datasets")
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / "default.json"
        payload = json.dumps(self.dataset, indent=2)
        out_file.write_text(payload, encoding="utf-8")
        log(f"Wrote {len(self.dataset)} records ({len(payload.encode('utf-8'))} bytes) to {out_file}")

    async def get_input(self) -> dict[str, Any]:
        return self._input

    async def charge(self, event_name: str, count: int = 1) -> None:
        self.charges.append({"event_name": event_name, "count": count})
        log(f"[PPE] Charged event='{event_name}' count={count}")

    async def push_data(self, data: list[dict[str, Any]] | dict[str, Any]) -> None:
        if isinstance(data, list):
            self.dataset.extend(data)
        else:
            self.dataset.append(data)

    async def set_value(self, key: str, value: Any) -> None:
        self.kv_store[key] = value


async def run_actor(local_input: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run the actor via Apify SDK when available, or via local fallback."""
    use_apify = False
    apify_actor_cls: Any = None

    if local_input is None:
        try:
            from apify import Actor as ApifyActor  # type: ignore[import-not-found]
            apify_actor_cls = ApifyActor
            use_apify = True
        except ImportError:
            use_apify = False

    if use_apify and apify_actor_cls is not None:
        async with apify_actor_cls:
            actor_input = await apify_actor_cls.get_input() or {}
            if hasattr(apify_actor_cls, "charge"):
                await apify_actor_cls.charge(event_name="actor-start", count=1)
            results = await asyncio.to_thread(run_compliance_checks, actor_input)
            if results:
                await apify_actor_cls.push_data(results)
                if hasattr(apify_actor_cls, "charge"):
                    await apify_actor_cls.charge(event_name="compliance-check", count=len(results))
            summary = {
                "total_checks": len(results),
                "critical_or_high": sum(1 for r in results if r.get("risk_level") in ("CRITICAL", "HIGH")),
            }
            await apify_actor_cls.set_value("OUTPUT", summary)
            return {"results": results, "summary": summary}

    adapter = _LocalActorAdapter(local_input=local_input)
    async with adapter:
        actor_input = await adapter.get_input()
        await adapter.charge(event_name="actor-start", count=1)
        results = await asyncio.to_thread(run_compliance_checks, actor_input)
        if results:
            await adapter.push_data(results)
            await adapter.charge(event_name="compliance-check", count=len(results))
        summary = {
            "total_checks": len(results),
            "critical_or_high": sum(1 for r in results if r.get("risk_level") in ("CRITICAL", "HIGH")),
            "charges": adapter.charges,
        }
        await adapter.set_value("OUTPUT", summary)
        return {"results": results, "summary": summary}


def _parse_cli_input(argv: list[str] | None = None) -> dict[str, Any] | None:
    parser = argparse.ArgumentParser(description="OFAC Sanctions & RDAP Domain Compliance Enricher")
    parser.add_argument("--input-json", type=str, default=None, help="JSON string of Actor input")
    args, _ = parser.parse_known_args(argv)
    if args.input_json:
        return json.loads(args.input_json)
    env_input = os.environ.get("APIFY_LOCAL_INPUT")
    if env_input:
        return json.loads(env_input)
    return None


async def main(argv: list[str] | None = None) -> None:
    local_input = _parse_cli_input(argv)
    output = await run_actor(local_input=local_input)
    log(f"Actor finished successfully: {json.dumps(output['summary'])}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
