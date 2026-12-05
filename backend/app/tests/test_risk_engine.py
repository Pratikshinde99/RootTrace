"""
app/tests/test_risk_engine.py

Deterministic tests for the RootTrace Risk Priority formula, Priority Bands,
and Policy Gate.

Includes:
- Section 13: Deterministic Payment-API fixture (CVE-2021-23337)
- Section 14: Deterministic Log4j fixture (CVE-2021-44228)
- Edge cases for depth attenuation G(d), CVSS normalization, EPSS
- Priority band boundaries
- Policy gate independent decision logic
"""

import math
import pytest
from app.services.risk.risk_engine import (
    calculate_roottrace_risk,
    calculate_depth_attenuation,
    POLICY_BLOCK,
    POLICY_NOT_BLOCKING,
    PRIORITY_CRITICAL,
    PRIORITY_HIGH,
    PRIORITY_MEDIUM,
    PRIORITY_LOW,
)


class TestDeterministicFixtures:
    def test_section_13_payment_api_fixture(self):
        """
        Section 13 Fixture:
            payment-api -> internal-router@1.4.0 -> lodash@4.17.15
            Depth: payment-api = d=0, internal-router = d=1, lodash = d=2
            Vulnerability: CVE-2021-23337
            CVSS: 7.2
            EPSS: 0.2133
            KEV: Not Listed (False)

        Expected:
            G(2) = 0.4765
            R(d,v) = 0.4940
            Priority: MEDIUM
            Policy: NOT BLOCKING
        """
        depth = 2
        cvss = 7.2
        epss = 0.2133
        kev_active = False

        g_2 = calculate_depth_attenuation(depth)
        assert round(g_2, 4) == 0.4765

        result = calculate_roottrace_risk(
            cvss_score=cvss,
            epss_score=epss,
            depth=depth,
            kev_active=kev_active,
        )

        assert result.depth == 2
        assert result.depth_factor == 0.4765
        assert result.normalized_cvss == 0.72
        assert result.epss == 0.2133
        assert result.kev_active is False
        assert result.risk_score == 0.4940
        assert result.priority == PRIORITY_MEDIUM
        assert result.policy_decision == POLICY_NOT_BLOCKING

    def test_section_14_log4j_fixture(self):
        """
        Section 14 Fixture:
            auth-service -> log4j-core@2.14.1
            Depth: auth-service = d=0, log4j-core = d=1
            Vulnerability: CVE-2021-44228
            CVSS: 10.0
            EPSS: 0.974
            KEV: Active (True)

        Expected:
            G(1) ≈ 0.5906
            R(d,v) ≈ 0.9090
            Priority: CRITICAL
            Policy: BLOCK
        """
        depth = 1
        cvss = 10.0
        epss = 0.974
        kev_active = True

        g_1 = calculate_depth_attenuation(depth)
        assert round(g_1, 4) == 0.5906

        result = calculate_roottrace_risk(
            cvss_score=cvss,
            epss_score=epss,
            depth=depth,
            kev_active=kev_active,
        )

        assert result.depth == 1
        assert result.depth_factor == 0.5906
        assert result.normalized_cvss == 1.0
        assert result.epss == 0.974
        assert result.kev_active is True
        assert abs(result.risk_score - 0.9090) < 0.001
        assert result.priority == PRIORITY_CRITICAL
        assert result.policy_decision == POLICY_BLOCK


class TestRiskFormulaAndBands:
    def test_depth_attenuation_properties(self):
        """G(d) must be sub-linear harmonic: G(0)=1.0, strictly decreasing as depth increases."""
        g0 = calculate_depth_attenuation(0)
        g1 = calculate_depth_attenuation(1)
        g2 = calculate_depth_attenuation(2)
        g5 = calculate_depth_attenuation(5)

        assert g0 == 1.0
        assert 0.59 < g1 < 0.60
        assert 0.47 < g2 < 0.48
        assert g0 > g1 > g2 > g5

    def test_priority_critical_threshold(self):
        """R >= 0.85 should be CRITICAL even if KEV is False."""
        # CVSS 9.5 (s_norm=0.95), EPSS 0.9, depth 0 (G=1.0) -> R = 0.45*0.95 + 0.35*0.9 + 0.2*1.0 = 0.4275 + 0.315 + 0.2 = 0.9425
        result = calculate_roottrace_risk(cvss_score=9.5, epss_score=0.9, depth=0, kev_active=False)
        assert result.risk_score >= 0.85
        assert result.priority == PRIORITY_CRITICAL
        assert result.policy_decision == POLICY_BLOCK

    def test_priority_high_threshold(self):
        """0.60 <= R < 0.85 with KEV False should be HIGH."""
        # CVSS 8.0 (s_norm=0.8), EPSS 0.4, depth 1 (G=0.5906)
        # R = 0.45*0.8 + 0.35*0.4 + 0.2*0.5906 = 0.36 + 0.14 + 0.1181 = 0.6181
        result = calculate_roottrace_risk(cvss_score=8.0, epss_score=0.4, depth=1, kev_active=False)
        assert 0.60 <= result.risk_score < 0.85
        assert result.priority == PRIORITY_HIGH

    def test_priority_low_threshold(self):
        """R < 0.35 should be LOW."""
        # CVSS 2.0 (s_norm=0.2), EPSS 0.01, depth 5
        result = calculate_roottrace_risk(cvss_score=2.0, epss_score=0.01, depth=5, kev_active=False)
        assert result.risk_score < 0.35
        assert result.priority == PRIORITY_LOW
        assert result.policy_decision == POLICY_NOT_BLOCKING

    def test_policy_blocking_independent_from_priority_label(self):
        """
        Policy decision is separate from priority.
        R >= 0.70 triggers BLOCK even if priority is HIGH (0.60 <= R < 0.85).
        """
        # CVSS 9.0 (s_norm=0.9), EPSS 0.6, depth 2 (G=0.4765)
        # R = 0.45*0.9 + 0.35*0.6 + 0.2*0.4765 = 0.405 + 0.210 + 0.0953 = 0.7103
        result = calculate_roottrace_risk(cvss_score=9.0, epss_score=0.6, depth=2, kev_active=False)
        assert 0.60 <= result.risk_score < 0.85
        assert result.priority == PRIORITY_HIGH
        assert result.policy_decision == POLICY_BLOCK  # R >= 0.70 triggers BLOCK!

    def test_kev_forces_critical_and_block_even_if_low_cvss(self):
        """Active KEV forces CRITICAL priority and BLOCK policy regardless of low CVSS/EPSS."""
        result = calculate_roottrace_risk(cvss_score=3.0, epss_score=0.05, depth=4, kev_active=True)
        assert result.priority == PRIORITY_CRITICAL
        assert result.policy_decision == POLICY_BLOCK
