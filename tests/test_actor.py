"""Unit and live smoke tests for the OFAC Sanctions & RDAP Domain Compliance Enricher Actor."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from src.main import (
    OfacSdnIndex,
    normalize_domain,
    parse_rdap_domain_response,
    run_actor,
)

ACTOR_ROOT = Path(__file__).resolve().parent.parent

SAMPLE_SDN_CSV = """\
36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0-
306,"BANCO NACIONAL DE CUBA",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"a.k.a. 'BNC'."
99001,"TORNADO CASH",-0- ,"CYBER2",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Digital Currency Address - ETH 0x8589427373D6D84E98730D7795D8f6f8731FDA16; Website tornado.cash."
"""


def test_actor_metadata_schemas_valid() -> None:
    actor_json = json.loads((ACTOR_ROOT / ".actor" / "actor.json").read_text(encoding="utf-8"))
    input_schema = json.loads((ACTOR_ROOT / ".actor" / "input_schema.json").read_text(encoding="utf-8"))
    ppe_schema = json.loads((ACTOR_ROOT / ".actor" / "pay_per_event.json").read_text(encoding="utf-8"))

    assert actor_json["actorSpecification"] == 1
    assert actor_json["name"] == "ofac-rdap-compliance"
    assert input_schema["schemaVersion"] == 1
    assert {"entities", "wallets", "domains"}.issubset(set(input_schema["properties"].keys()))
    assert "actor-start" in ppe_schema
    assert "compliance-check" in ppe_schema
    assert ppe_schema["actor-start"]["eventPriceUsd"] > 0
    assert ppe_schema["compliance-check"]["eventPriceUsd"] > 0


def test_ofac_exact_fuzzy_and_wallet_matching() -> None:
    idx = OfacSdnIndex.from_csv_text(SAMPLE_SDN_CSV)
    assert len(idx.entries) == 3

    # Exact match
    exact = idx.screen_entity("Banco Nacional de Cuba")
    assert exact["matched"] is True
    assert exact["risk_level"] == "CRITICAL"
    assert exact["matches"][0]["match_type"] == "EXACT"
    assert exact["matches"][0]["confidence"] == 1.0

    # Fuzzy match
    fuzzy = idx.screen_entity("Banco Nacional Cuba", fuzzy_threshold=0.80)
    assert fuzzy["matched"] is True
    assert fuzzy["matches"][0]["match_type"] == "FUZZY"
    assert fuzzy["matches"][0]["confidence"] >= 0.80

    # Clean entity
    clean = idx.screen_entity("Totally Unrelated Benign Corp LLC")
    assert clean["matched"] is False
    assert clean["risk_level"] == "CLEAR"

    # Wallet match (case-insensitive)
    hit_wallet = idx.screen_wallet("0x8589427373d6d84e98730d7795d8f6f8731fda16")
    assert hit_wallet["matched"] is True
    assert hit_wallet["risk_level"] == "CRITICAL"
    assert hit_wallet["matches"][0]["currency"] == "ETH"
    assert hit_wallet["matches"][0]["sdn_name"] == "TORNADO CASH"

    # Clean wallet
    clean_wallet = idx.screen_wallet("0x000000000000000000000000000000000000dead")
    assert clean_wallet["matched"] is False
    assert clean_wallet["risk_level"] == "CLEAR"


def test_rdap_domain_normalization_and_parsing() -> None:
    assert normalize_domain("https://www.GitHub.com/hpower2") == "github.com"
    assert normalize_domain("  EXAMPLE.COM:443/path ") == "example.com"

    sample_rdap = {
        "ldhName": "GITHUB.COM",
        "status": [
            "client delete prohibited",
            "client transfer prohibited",
            "client update prohibited",
        ],
        "events": [
            {"eventAction": "registration", "eventDate": "2007-10-09T18:20:50Z"},
            {"eventAction": "expiration", "eventDate": "2028-10-09T18:20:50Z"},
            {"eventAction": "last changed", "eventDate": "2026-09-07T09:22:52Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "handle": "292",
                "publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}],
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "MarkMonitor Inc."]]],
            }
        ],
        "nameservers": [{"ldhName": "DNS1.P08.NSONE.NET"}],
        "secureDNS": {"delegationSigned": False},
    }
    parsed = parse_rdap_domain_response(
        domain="github.com",
        tld="com",
        rdap_server="https://rdap.verisign.com/com/v1",
        payload=sample_rdap,
        now=datetime(2026, 12, 7, 0, 0, tzinfo=timezone.utc),
    )
    assert parsed["registrar"] == "MarkMonitor Inc."
    assert parsed["iana_registrar_id"] == "292"
    assert parsed["domain_age_days"] > 6000
    assert parsed["risk_level"] == "LOW"
    assert parsed["compliance_flags"] == []


def test_live_ofac_sdn_and_iana_rdap_end_to_end(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    output = asyncio.run(
        run_actor(
            local_input={
                "entities": ["BANCO NACIONAL DE CUBA", "Acme Cloud Systems Incorporated"],
                "wallets": ["0x8589427373D6D84E98730D7795D8f6f8731FDA16"],
                "domains": ["github.com"],
                "fuzzyThreshold": 0.84,
            }
        )
    )
    results = output["results"]
    assert len(results) == 4

    by_input = {r["input"]: r for r in results}

    # 1. Live OFAC SDN hit
    bnc = by_input["BANCO NACIONAL DE CUBA"]
    assert bnc["matched"] is True
    assert bnc["risk_level"] == "CRITICAL"

    # 2. Live OFAC clean entity
    acme = by_input["Acme Cloud Systems Incorporated"]
    assert acme["matched"] is False
    assert acme["risk_level"] == "CLEAR"

    # 3. Live OFAC crypto wallet check (structure verified regardless of Treasury list updates)
    wallet_res = by_input["0x8589427373D6D84E98730D7795D8f6f8731FDA16"]
    assert wallet_res["check_type"] == "OFAC_WALLET"
    assert wallet_res["risk_level"] in ("CRITICAL", "CLEAR")

    # 4. Live IANA RDAP domain enrichment
    gh = by_input["github.com"]
    assert gh["check_type"] == "RDAP_DOMAIN"
    assert gh["registrar"]
    assert gh["created_at"]
    assert gh["expires_at"]
    assert gh["domain_age_days"] is not None and gh["domain_age_days"] > 3650

    # Verify PPE charge accounting and local dataset output
    charges = output["summary"]["charges"]
    assert charges[0] == {"event_name": "actor-start", "count": 1}
    assert charges[1] == {"event_name": "compliance-check", "count": 4}
    dataset_file = tmp_path / "storage" / "datasets" / "default.json"
    assert dataset_file.exists()
    assert len(json.loads(dataset_file.read_text(encoding="utf-8"))) == 4
