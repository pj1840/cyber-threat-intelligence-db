from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from pydantic import BaseModel

from .db import SessionLocal, q
from .routes import demo   # ✅ relative import from the same package

# --- create the FastAPI app FIRST ---
app = FastAPI(title="CTI DB API")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)

# register routers AFTER app exists
app.include_router(demo.router)  # ✅ now app is defined

# ----------- DB session dependency -----------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ----------- Health -----------
@app.get("/health")
def health(db: Session = Depends(get_db)):
    try:
        q(db, "SELECT 1")
        return {"ok": True}
    except Exception as e:
        raise HTTPException(500, str(e))

# ----------- Entities (read) -----------
@app.get("/actors")
def list_actors(db: Session = Depends(get_db)):
    rows = q(db, "SELECT Actor_id, name, origin_country, motivation FROM Threat_Actor").mappings().all()
    return list(rows)

@app.get("/campaigns")
def list_campaigns(db: Session = Depends(get_db)):
    rows = q(db, """
        SELECT Campaign_id, Actor_id, name, start_date, end_date
        FROM Campaign ORDER BY start_date DESC
    """).mappings().all()
    return list(rows)

@app.get("/attacks")
def list_attacks(db: Session = Depends(get_db)):
    rows = q(db, """
      SELECT A.Attack_id, A.Campaign_id, A.date, A.method, A.severity
      FROM Attack A ORDER BY A.date DESC
    """).mappings().all()
    return list(rows)

# ----------- Stored Procs -----------
class RegisterAttackIn(BaseModel):
    attack_id: str
    campaign_id: str
    date: str            # YYYY-MM-DD
    method: str
    severity: str        # e.g., 'High', 'Critical'
    target_id: str

@app.post("/ops/register-attack")
def register_attack(payload: RegisterAttackIn, db: Session = Depends(get_db)):
    sql = """
    CALL sp_RegisterNewAttack(:attack_id, :campaign_id, :date, :method, :severity, :target_id)
    """
    res = q(db, sql, **payload.model_dump()).all()
    return {"result": res[0][0] if res else "ok"}

@app.get("/reports/summary")
def report_summary(start_date: str, end_date: str, db: Session = Depends(get_db)):
    sql = "CALL sp_GenerateThreatSummary(:s, :e)"
    rows = q(db, sql, s=start_date, e=end_date).mappings().all()
    return list(rows)

@app.get("/vulns/assess")
def vulns_assess(min_sev: float = 7.0, db: Session = Depends(get_db)):
    sql = "CALL sp_VulnerabilityRiskAssessment(:m)"
    rows = q(db, sql, m=min_sev).mappings().all()
    return list(rows)

# ----------- Analytical Queries -----------
@app.get("/analytics/top-malware")
def top_malware(db: Session = Depends(get_db)):
    rows = q(db, """
    SELECT MT.name AS malware, MT.type AS tool_type, COUNT(AUMT.Attack_id) AS uses
    FROM Malware_Tool MT
    JOIN Attack_Uses_Malware_Tool AUMT ON MT.Malware_id = AUMT.Malware_id
    GROUP BY MT.name, MT.type
    ORDER BY uses DESC LIMIT 5
    """).mappings().all()
    return list(rows)

@app.get("/analytics/critical-vulns")
def crit_vulns(db: Session = Depends(get_db)):
    rows = q(db, """
    SELECT V.cve_id, V.description, V.severity_score
    FROM Vulnerability V
    JOIN Attack_Exploits_Vulnerability AEV ON V.vuln_id = AEV.vuln_id
    WHERE V.severity_score >= 9.0
    GROUP BY V.cve_id, V.description, V.severity_score
    ORDER BY V.severity_score DESC
    """).mappings().all()
    return list(rows)
