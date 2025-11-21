# app/routes/demo.py
from fastapi import APIRouter, Query
from sqlalchemy import text

# ✅ import the engine factory from your package
from ..db import get_engine  # (and NOT SessionLocal/q here)

router = APIRouter(prefix="/demo", tags=["demo"])
engine = get_engine()

# ---------- TRIGGER DEMO ----------
@router.post("/trigger-critical", summary="Insert a Critical attack to fire trigger")
def trigger_critical_attack(attack_id: str = "A_DEMO", campaign_id: str = "C_101"):
    """
    Inserts a Critical severity attack (fires trg_AlertOnCriticalAttack)
    Then returns the most recent alert_log row.
    """
    sql_insert = text("""
        INSERT INTO Attack (Attack_id, Campaign_id, date, method, severity)
        VALUES (:aid, :cid, CURDATE(), 'Ransomware - DEMO', 'Critical');
    """)
    sql_alert = text("""
        SELECT * FROM Attack_Alert_Log ORDER BY logged_at DESC LIMIT 1;
    """)
    with engine.begin() as conn:
        conn.execute(sql_insert, {"aid": attack_id, "cid": campaign_id})
        row = conn.execute(sql_alert).mappings().first()
        return {"inserted_attack_id": attack_id, "alert": dict(row) if row else None}

@router.get("/alerts", summary="View latest trigger alerts")
def get_alerts(limit: int = 20):
    stmt = text("SELECT * FROM Attack_Alert_Log ORDER BY logged_at DESC LIMIT :lim")
    with engine.begin() as conn:
        rows = conn.execute(stmt, {"lim": limit}).mappings().all()
        return [dict(r) for r in rows]

# ---------- UDF DEMOS ----------
@router.get("/fn/threat-actor-score")
def fn_threat_actor_score(actor_id: str = Query(..., alias="actor_id")):
    stmt = text("SELECT fn_ThreatActorDangerScore(:aid) AS score;")
    with engine.begin() as conn:
        row = conn.execute(stmt, {"aid": actor_id}).mappings().first()
        return dict(row)

@router.get("/fn/campaign-duration")
def fn_campaign_duration(campaign_id: str):
    stmt = text("SELECT fn_CampaignDuration(:cid) AS days;")
    with engine.begin() as conn:
        row = conn.execute(stmt, {"cid": campaign_id}).mappings().first()
        return dict(row)

@router.get("/fn/is-high-risk")
def fn_is_high_risk(sector: str):
    stmt = text("SELECT fn_IsHighRiskSector(:s) AS is_high_risk;")
    with engine.begin() as conn:
        row = conn.execute(stmt, {"s": sector}).mappings().first()
        return dict(row)

@router.get("/fn/active-campaigns")
def fn_active_campaigns(actor_id: str):
    stmt = text("SELECT fn_ActiveCampaignCount(:aid) AS active;")
    with engine.begin() as conn:
        row = conn.execute(stmt, {"aid": actor_id}).mappings().first()
        return dict(row)

@router.get("/fn/malware-prevalence")
def fn_malware_prevalence(malware_id: str):
    stmt = text("SELECT fn_MalwarePrevalence(:mid) AS prevalence;")
    with engine.begin() as conn:
        row = conn.execute(stmt, {"mid": malware_id}).mappings().first()
        return dict(row)

# ---------- ANALYTICAL QUERIES ----------
@router.get("/q/actor-frequency")
def q_actor_frequency():
    stmt = text("""
        SELECT T.name AS actor_name, COUNT(A.Attack_id) AS total_attacks
        FROM Threat_Actor T
        JOIN Campaign C ON T.Actor_id = C.Actor_id
        JOIN Attack A   ON C.Campaign_id = A.Campaign_id
        GROUP BY T.name
        ORDER BY total_attacks DESC;
    """)
    with engine.begin() as conn:
        rows = conn.execute(stmt).mappings().all()
        return [dict(r) for r in rows]

@router.get("/q/critical-vulns")
def q_critical_vulns():
    stmt = text("""
        SELECT V.cve_id, V.description, V.severity_score
        FROM Vulnerability V
        JOIN Attack_Exploits_Vulnerability AEV ON V.vuln_id = AEV.vuln_id
        WHERE V.severity_score >= 9.0
        GROUP BY V.cve_id, V.description, V.severity_score
        ORDER BY V.severity_score DESC;
    """)
    with engine.begin() as conn:
        rows = conn.execute(stmt).mappings().all()
        return [dict(r) for r in rows]

@router.get("/q/top-malware-uses")
def q_top_malware_uses(limit: int = 5):
    stmt = text("""
        SELECT MT.name AS malware, MT.type AS tool_type, COUNT(AUMT.Attack_id) AS uses
        FROM Malware_Tool MT
        JOIN Attack_Uses_Malware_Tool AUMT ON MT.Malware_id = AUMT.Malware_id
        GROUP BY MT.name, MT.type
        ORDER BY uses DESC
        LIMIT :lim;
    """)
    with engine.begin() as conn:
        rows = conn.execute(stmt, {"lim": limit}).mappings().all()
        return [dict(r) for r in rows]
