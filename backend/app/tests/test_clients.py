"""
app/tests/test_clients.py

Unit tests for external advisory clients with mocked responses:
- NVD 2.0 Client (CVE found, 404 not found, CVSS v3.1, CWEs, missing CVSS, 429 rate limit, timeout)
- FIRST EPSS Client (CVE found, 404 not found, probability normalization [0.0, 1.0], snapshot parsing, timeout)
- CISA KEV Client (CVE listed -> CHECKED, CVE not listed -> NOT_LISTED, malformed catalog, network failure -> ERROR)
"""

import httpx
import pytest
from unittest.mock import patch, MagicMock

from app.clients.nvd_client import NVDClient, NVDRecord
from app.clients.epss_client import EPSSClient, EPSSRecord
from app.clients.cisa_kev_client import CISAKEVClient, KEVRecord


class TestNVDClient:
    def test_nvd_cve_found_extracts_cvss_and_cwe(self):
        """Mocked NVD 2.0 response extracts CVSS v3.1 base score, vector, severity, and CWEs."""
        mock_response_data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-23337",
                        "published": "2021-02-15T00:00:00.000",
                        "lastModified": "2021-02-20T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "descriptions": [
                            {"lang": "en", "value": "Lodash command injection vulnerability"}
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "type": "Primary",
                                    "cvssData": {
                                        "version": "3.1",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
                                        "baseScore": 7.2,
                                        "baseSeverity": "HIGH",
                                    }
                                }
                            ]
                        },
                        "weaknesses": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "description": [
                                    {"lang": "en", "value": "CWE-94"}
                                ]
                            }
                        ],
                    }
                }
            ]
        }

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_response_data

        client = NVDClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: NVDRecord = client.get_cve("CVE-2021-23337")

        assert record.cve_id == "CVE-2021-23337"
        assert record.cvss_score == 7.2
        assert record.cvss_severity == "HIGH"
        assert "CVSS:3.1" in record.cvss_vector
        assert record.cwes[0] == "CWE-94"
        assert record.primary_cwe == "CWE-94"
        assert record.evidence_status == "RETRIEVED"
        assert record.http_status == 200

    def test_cve_2021_23337_deterministic_cwe_94_extraction(self):
        """Assert that official NVD mapping for CVE-2021-23337 resolves strictly to CWE-94."""
        mock_response_data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-23337",
                        "weaknesses": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "description": [{"lang": "en", "value": "CWE-94"}]
                            }
                        ],
                    }
                }
            ]
        }
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_response_data

        client = NVDClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: NVDRecord = client.get_cve("CVE-2021-23337")

        assert record.cve_id == "CVE-2021-23337"
        assert record.primary_cwe == "CWE-94"
        assert "CWE-94" in record.cwes

    def test_nvd_multiple_weaknesses_prioritizes_primary_source(self):
        """When multiple CWEs exist, Primary NIST entry takes precedence over secondary, preserving mappings."""
        mock_response_data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-23337",
                        "weaknesses": [
                            {
                                "source": "report@snyk.io",
                                "type": "Secondary",
                                "description": [{"lang": "en", "value": "CWE-78"}]
                            },
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "description": [{"lang": "en", "value": "CWE-94"}]
                            }
                        ],
                    }
                }
            ]
        }
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_response_data

        client = NVDClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: NVDRecord = client.get_cve("CVE-2021-23337")

        # Primary CWE must be first despite Secondary appearing first in JSON array
        assert record.primary_cwe == "CWE-94"
        assert record.cwes[0] == "CWE-94"
        assert "CWE-78" in record.cwes
        # Mapping info preserved
        assert len(record.weakness_mappings) == 2
        sources = {m["source"]: m["cwe_id"] for m in record.weakness_mappings}
        assert sources["nvd@nist.gov"] == "CWE-94"
        assert sources["report@snyk.io"] == "CWE-78"

    def test_nvd_cve_not_found_returns_not_found_status(self):
        """CVE not present in NVD returns NOT_FOUND status factual claim, not network ERROR."""
        mock_response_data = {"vulnerabilities": []}
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_response_data

        client = NVDClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: NVDRecord = client.get_cve("CVE-9999-99999")

        assert record.cve_id == "CVE-9999-99999"
        assert record.evidence_status == "NOT_FOUND"
        assert record.cvss_score is None

    def test_nvd_missing_cvss_metric_does_not_invent_score(self):
        """When NVD entry has no CVSS score, cvss_score remains None."""
        mock_response_data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-0001",
                        "descriptions": [{"lang": "en", "value": "Vulnerability with pending CVSS"}],
                        "metrics": {},
                    }
                }
            ]
        }

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_response_data

        client = NVDClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: NVDRecord = client.get_cve("CVE-2024-0001")

        assert record.cve_id == "CVE-2024-0001"
        assert record.cvss_score is None
        assert record.evidence_status == "RETRIEVED"

    def test_nvd_rate_limit_backoff(self):
        """HTTP 429 triggers retry handling."""
        mock_429 = MagicMock()
        mock_429.status_code = 429
        mock_429.headers = {"Retry-After": "1"}

        mock_200 = MagicMock()
        mock_200.status_code = 200
        mock_200.json.return_value = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-23337",
                        "metrics": {
                            "cvssMetricV31": [{"cvssData": {"baseScore": 7.2}}]
                        },
                    }
                }
            ]
        }

        client = NVDClient()
        # First call returns 429, second returns 200
        with patch.object(httpx.Client, "get", side_effect=[mock_429, mock_200]):
            with patch("time.sleep", return_value=None):
                record = client.get_cve("CVE-2021-23337")

        assert record.cve_id == "CVE-2021-23337"
        assert record.cvss_score == 7.2
        assert record.evidence_status == "RETRIEVED"

    def test_nvd_timeout_returns_error_record(self):
        """Network timeout returns ERROR record without raising unhandled exception."""
        client = NVDClient()
        with patch.object(httpx.Client, "get", side_effect=httpx.TimeoutException("Read timed out")):
            record = client.get_cve("CVE-2021-23337")

        assert record.cve_id == "CVE-2021-23337"
        assert record.evidence_status == "ERROR"
        assert record.error_state is not None


class TestEPSSClient:
    def test_epss_score_extraction_and_normalization(self):
        """FIRST EPSS returns probability between 0.0 and 1.0 without premature scaling."""
        mock_data = {
            "status": "OK",
            "status-code": 200,
            "data": [
                {
                    "cve": "CVE-2021-23337",
                    "epss": "0.21330",
                    "percentile": "0.96120",
                    "date": "2024-03-01",
                }
            ],
        }

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_data

        client = EPSSClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: EPSSRecord = client.get_score("CVE-2021-23337")

        assert record.cve_id == "CVE-2021-23337"
        assert record.epss_score == 0.2133
        assert record.percentile == 0.9612
        assert record.date == "2024-03-01"
        assert record.evidence_status == "RETRIEVED"
        assert 0.0 <= record.epss_score <= 1.0

    def test_epss_cve_not_found(self):
        """CVE not found in EPSS returns NOT_FOUND status."""
        mock_data = {"status": "OK", "data": []}
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_data

        client = EPSSClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: EPSSRecord = client.get_score("CVE-9999-99999")

        assert record.cve_id == "CVE-9999-99999"
        assert record.evidence_status == "NOT_FOUND"
        assert record.epss_score is None

    def test_epss_timeout_returns_error(self):
        """EPSS client handles request timeout gracefully."""
        client = EPSSClient()
        with patch.object(httpx.Client, "get", side_effect=httpx.TimeoutException("Read timed out")):
            record = client.get_score("CVE-2021-23337")

        assert record.evidence_status == "ERROR"
        assert record.epss_score is None


class TestCISAKEVClient:
    def test_cisa_kev_active_cve(self):
        """CVE present in KEV catalog returns CHECKED and kev_active=True."""
        mock_catalog_data = {
            "title": "CISA Known Exploited Vulnerabilities",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "vendorProject": "Apache",
                    "product": "Log4j",
                    "vulnerabilityName": "Apache Log4j Remote Code Execution",
                    "dateAdded": "2021-12-10",
                    "shortDescription": "Log4j RCE vulnerability",
                    "requiredAction": "Apply updates",
                    "dueDate": "2021-12-24",
                    "knownRansomwareCampaignUse": "Known",
                }
            ],
        }

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_catalog_data

        client = CISAKEVClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: KEVRecord = client.check_cve("CVE-2021-44228")

        assert record.cve_id == "CVE-2021-44228"
        assert record.kev_active is True
        assert record.evidence_status == "CHECKED"
        assert record.date_added == "2021-12-10"
        assert record.known_ransomware_campaign_use == "Known"

    def test_cisa_kev_cve_not_listed(self):
        """CVE absent from KEV catalog returns NOT_LISTED (distinct from network ERROR)."""
        mock_catalog_data = {
            "vulnerabilities": [
                {"cveID": "CVE-2021-44228"}
            ]
        }

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_catalog_data

        client = CISAKEVClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp):
            record: KEVRecord = client.check_cve("CVE-2021-23337")

        assert record.cve_id == "CVE-2021-23337"
        assert record.kev_active is False
        assert record.evidence_status == "NOT_LISTED"

    def test_cisa_kev_download_failure_returns_error(self):
        """When catalog download fails completely, returns ERROR record."""
        client = CISAKEVClient()
        with patch.object(httpx.Client, "get", side_effect=httpx.ConnectError("Failed to connect")):
            record = client.check_cve("CVE-2021-23337")

        assert record.cve_id == "CVE-2021-23337"
        assert record.kev_active is False
        assert record.evidence_status == "ERROR"
