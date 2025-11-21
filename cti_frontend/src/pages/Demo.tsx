import { useState } from "react";
import { api } from "../api";
import DataTable from "../components/DataTable";

export default function Demo() {
  // Trigger state
  const [alertRows, setAlertRows] = useState<any[]>([]);
  const [resultMsg, setResultMsg] = useState("");

  // UDF state
  const [actorId, setActorId] = useState("TA_001");
  const [campaignId, setCampaignId] = useState("C_101");
  const [sector, setSector] = useState("Financial");
  const [malwareId, setMalwareId] = useState("M_501");
  const [udfOut, setUdfOut] = useState<any>({});

  // Query state
  const [actorFreq, setActorFreq] = useState<any[]>([]);
  const [critVulns, setCritVulns] = useState<any[]>([]);
  const [topMalware, setTopMalware] = useState<any[]>([]);

  // ---------- Trigger demo ----------
  const fireTrigger = async () => {
    setResultMsg("Inserting Critical attack…");
    try {
      const attack_id = `A_DEMO_${Date.now().toString().slice(-5)}`;
      const { data } = await api.post("/demo/trigger-critical", null, {
        params: { attack_id, campaign_id: "C_101" },
      });
      setResultMsg(`Inserted ${data.inserted_attack_id}. Trigger wrote alert.`);
      await loadAlerts();
    } catch (e:any) {
      setResultMsg("Error: " + (e?.response?.data?.detail || e.message));
    }
  };

  const loadAlerts = async () => {
    const { data } = await api.get("/demo/alerts", { params: { limit: 20 } });
    setAlertRows(data);
  };

  // ---------- UDF demos ----------
  const runUdfs = async () => {
    const [score, days, risk, active, prev] = await Promise.all([
      api.get("/demo/fn/threat-actor-score", { params:{ actor_id: actorId } }),
      api.get("/demo/fn/campaign-duration", { params:{ campaign_id: campaignId } }),
      api.get("/demo/fn/is-high-risk", { params:{ sector } }),
      api.get("/demo/fn/active-campaigns", { params:{ actor_id: actorId } }),
      api.get("/demo/fn/malware-prevalence", { params:{ malware_id: malwareId } }),
    ]);
    setUdfOut({
      danger_score: score.data.score,
      campaign_days: days.data.days,
      is_high_risk: risk.data.is_high_risk,
      active_campaigns: active.data.active,
      malware_prevalence: prev.data.prevalence,
    });
  };

  // ---------- Queries ----------
  const runQueries = async () => {
    const [freq, vulns, tm] = await Promise.all([
      api.get("/demo/q/actor-frequency"),
      api.get("/demo/q/critical-vulns"),
      api.get("/demo/q/top-malware-uses", { params:{ limit: 5 } }),
    ]);
    setActorFreq(freq.data);
    setCritVulns(vulns.data);
    setTopMalware(tm.data);
  };

  return (
    <div className="container grid">
      <div className="card">
        <h2>Trigger Demo — <span style={{color:"#ff073a"}}>trg_AlertOnCriticalAttack</span></h2>
        <p className="help">Inserts a <b>Critical</b> attack → trigger logs to <code>Attack_Alert_Log</code>.</p>
        <div style={{display:"flex", gap:8}}>
          <button className="btn" onClick={fireTrigger}>Insert Critical Attack</button>
          <button className="btn" onClick={loadAlerts}>Refresh Alerts</button>
          <span className="help">{resultMsg}</span>
        </div>
        <div style={{marginTop:12}}>
          <DataTable
            columns={[
              {key:"log_id", label:"Log ID"},
              {key:"attack_id", label:"Attack"},
              {key:"severity", label:"Severity"},
              {key:"alert_message", label:"Message"},
              {key:"logged_at", label:"Logged At"},
            ]}
            rows={alertRows}
            empty="No alerts yet"
          />
        </div>
      </div>

      <div className="card">
        <h2>Function Demos — UDFs</h2>
        <div className="grid grid-3" style={{marginBottom:8}}>
          <label>Actor ID
            <input className="input" value={actorId} onChange={e=>setActorId(e.target.value)} />
          </label>
          <label>Campaign ID
            <input className="input" value={campaignId} onChange={e=>setCampaignId(e.target.value)} />
          </label>
          <label>Sector
            <input className="input" value={sector} onChange={e=>setSector(e.target.value)} />
          </label>
          <label>Malware ID
            <input className="input" value={malwareId} onChange={e=>setMalwareId(e.target.value)} />
          </label>
        </div>
        <button className="btn" onClick={runUdfs}>Run Functions</button>
        <div style={{marginTop:12}} className="grid grid-3">
          <Stat label="Danger Score" value={udfOut.danger_score}/>
          <Stat label="Campaign Days" value={udfOut.campaign_days}/>
          <Stat label="High-Risk Sector?" value={udfOut.is_high_risk}/>
          <Stat label="Active Campaigns" value={udfOut.active_campaigns}/>
          <Stat label="Malware Prevalence" value={udfOut.malware_prevalence}/>
        </div>
      </div>

      <div className="card">
        <h2>Analytical Queries</h2>
        <button className="btn" onClick={runQueries}>Run All Queries</button>

        <h3 style={{marginTop:12}}>Threat Actor Attack Frequency</h3>
        <DataTable
          columns={[
            {key:"actor_name", label:"Actor"},
            {key:"total_attacks", label:"Total Attacks"},
          ]}
          rows={actorFreq}
          empty="No data"
        />

        <h3 style={{marginTop:12}}>Critical Vulnerabilities (CVSS ≥ 9 exploited)</h3>
        <DataTable
          columns={[
            {key:"cve_id", label:"CVE"},
            {key:"description", label:"Description"},
            {key:"severity_score", label:"CVSS"},
          ]}
          rows={critVulns}
          empty="None found"
        />

        <h3 style={{marginTop:12}}>Top Malware by Usage</h3>
        <DataTable
          columns={[
            {key:"malware", label:"Malware"},
            {key:"tool_type", label:"Type"},
            {key:"uses", label:"Uses"},
          ]}
          rows={topMalware}
          empty="No usage"
        />
      </div>
    </div>
  );
}

function Stat({label, value}:{label:string; value:any}) {
  return (
    <div className="card" style={{textAlign:"center"}}>
      <div className="help">{label}</div>
      <div className="stat">{value ?? "—"}</div>
    </div>
  );
}
