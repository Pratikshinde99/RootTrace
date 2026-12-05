"""
app/services/risk/risk_engine.py

Centralized deterministic Risk Priority and Policy Gate engine for RootTrace.

Formula:
    R(d,v) = 0.45 * S_norm(v) + 0.35 * E(v) + 0.20 * G(d)

Where:
    S_norm(v) = CVSS / 10.0  (scale [0, 1])
    E(v)      = EPSS probability  (scale [0, 1])
    G(d)      = 1.0 / (1.0 + ln(1 + d))  (sub-linear harmonic depth attenuation)

Name:
    RootTrace Risk Priority

Priority Bands:
    CRITICAL : R >= 0.85 OR KEV is active
    HIGH     : 0.60 <= R < 0.85
    MEDIUM   : 0.35 <= R < 0.60
    LOW      : R < 0.35

Policy Gate:
    BLOCK        : R >= 0.70 OR KEV is active
    NOT BLOCKING : otherwise
"""

import math
from typing import Optional
from pydantic import BaseModel, Field

# Constants for Risk Engine
WEIGHT_SEVERITY = 0.45
WEIGHT_EXPLOITABILITY = 0.35
WEIGHT_DEPTH = 0.20

# Policy & Priority Thresholds
POLICY_BLOCK_THRESHOLD = 0.70
PRIORITY_CRITICAL_THRESHOLD = 0.85
PRIORITY_HIGH_THRESHOLD = 0.60
PRIORITY_MEDIUM_THRESHOLD = 0.35

# Priority Strings
PRIORITY_CRITICAL = "CRITICAL"
PRIORITY_HIGH = "HIGH"
PRIORITY_MEDIUM = "MEDIUM"
PRIORITY_LOW = "LOW"
PRIORITY_UNSCORED = "UNSCORED"

# Policy Strings
POLICY_BLOCK = "BLOCK"
POLICY_NOT_BLOCKING = "NOT BLOCKING"


class RiskResult(BaseModel):
    """Encapsulates the exact mathematical risk calculation and policy decision."""
    depth: int = Field(..., ge=0, description="Topological distance d from root.")
    depth_factor: float = Field(..., description="G(d) = 1 / (1 + ln(1 + d))")
    normalized_cvss: Optional[float] = Field(default=None, description="S_norm(v) = CVSS / 10")
    epss: Optional[float] = Field(default=None, description="E(v) = EPSS probability")
    kev_active: bool = Field(default=False, description="Whether actively listed in CISA KEV")
    risk_score: Optional[float] = Field(default=None, description="R(d,v) composite priority score, None if UNSCORED")
    priority: str = Field(..., description="Priority band: CRITICAL / HIGH / MEDIUM / LOW / UNSCORED")
    policy_decision: str = Field(..., description="Policy action: BLOCK / NOT BLOCKING")


def calculate_depth_attenuation(depth: int) -> float:
    """
    Calculate sub-linear harmonic depth attenuation G(d).
    G(d) = 1.0 / (1.0 + ln(1 + d))
    
    Guarantees:
        G(0) = 1.0
        G(1) = 1 / (1 + ln(2)) ≈ 0.5906
        G(2) = 1 / (1 + ln(3)) ≈ 0.4765
    """
    if depth < 0:
        depth = 0
    return 1.0 / (1.0 + math.log(1.0 + depth))


def calculate_roottrace_risk(
    cvss_score: Optional[float] = None,
    epss_score: Optional[float] = None,
    depth: int = 1,
    kev_active: bool = False,
) -> RiskResult:
    """
    Centrally compute RootTrace Risk Priority R(d,v), Priority Band, and Policy Decision.

    Evidence-First Rules:
    - Both CVSS and EPSS available:
        R(d,v) = 0.45 * S_norm(v) + 0.35 * E(v) + 0.20 * G(d)
    - One scoring input missing:
        Renormalize remaining available weights to sum to 1.0.
    - Both CVSS and EPSS missing:
        risk_score = None, priority = UNSCORED.
        (KEV can still independently make finding BLOCK).
    """
    safe_depth = max(0, int(depth))
    g_d = calculate_depth_attenuation(safe_depth)

    has_cvss = cvss_score is not None
    has_epss = epss_score is not None

    s_norm = None
    if has_cvss:
        safe_cvss = max(0.0, min(10.0, float(cvss_score)))
        s_norm = round(safe_cvss / 10.0, 4)

    e_val = None
    if has_epss:
        e_val = round(max(0.0, min(1.0, float(epss_score))), 4)

    # 1. Both missing -> UNSCORED
    if not has_cvss and not has_epss:
        policy_decision = POLICY_BLOCK if kev_active else POLICY_NOT_BLOCKING
        priority = PRIORITY_CRITICAL if kev_active else PRIORITY_UNSCORED
        return RiskResult(
            depth=safe_depth,
            depth_factor=round(g_d, 4),
            normalized_cvss=None,
            epss=None,
            kev_active=kev_active,
            risk_score=None,
            priority=priority,
            policy_decision=policy_decision,
        )

    # 2. Both present -> Frozen standard weights
    if has_cvss and has_epss:
        raw_r = (WEIGHT_SEVERITY * s_norm) + (WEIGHT_EXPLOITABILITY * e_val) + (WEIGHT_DEPTH * g_d)
        r_score = round(raw_r, 4)

    # 3. Only CVSS present -> Renormalize severity (0.45) & depth (0.20)
    elif has_cvss and not has_epss:
        denom = WEIGHT_SEVERITY + WEIGHT_DEPTH  # 0.65
        w_sev = WEIGHT_SEVERITY / denom
        w_depth = WEIGHT_DEPTH / denom
        raw_r = (w_sev * s_norm) + (w_depth * g_d)
        r_score = round(raw_r, 4)

    # 4. Only EPSS present -> Renormalize exploitability (0.35) & depth (0.20)
    else:  # not has_cvss and has_epss
        denom = WEIGHT_EXPLOITABILITY + WEIGHT_DEPTH  # 0.55
        w_epss = WEIGHT_EXPLOITABILITY / denom
        w_depth = WEIGHT_DEPTH / denom
        raw_r = (w_epss * e_val) + (w_depth * g_d)
        r_score = round(raw_r, 4)

    # Priority determination
    if r_score >= PRIORITY_CRITICAL_THRESHOLD or kev_active:
        priority = PRIORITY_CRITICAL
    elif r_score >= PRIORITY_HIGH_THRESHOLD:
        priority = PRIORITY_HIGH
    elif r_score >= PRIORITY_MEDIUM_THRESHOLD:
        priority = PRIORITY_MEDIUM
    else:
        priority = PRIORITY_LOW

    # Policy gate determination (BLOCK if R >= 0.70 OR KEV active)
    if r_score >= POLICY_BLOCK_THRESHOLD or kev_active:
        policy_decision = POLICY_BLOCK
    else:
        policy_decision = POLICY_NOT_BLOCKING

    return RiskResult(
        depth=safe_depth,
        depth_factor=round(g_d, 4),
        normalized_cvss=s_norm,
        epss=e_val,
        kev_active=kev_active,
        risk_score=r_score,
        priority=priority,
        policy_decision=policy_decision,
    )
