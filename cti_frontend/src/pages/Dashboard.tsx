import { useEffect, useState } from "react";
import { api } from "../api";
import DataTable from "../components/DataTable";
import StatCard from "../components/StatCard";
import type { ThreatSummary, MalwareRow, CritVuln } from "../types";

export default function Dashboard() {
  const [health, setHealth] = useState("checking…");
  const [summary, setSummary] = useState<ThreatSummary[]>([]);
  const [topMalware, setTopMalware] = useState<MalwareRow[]>([]);
  const [critVulns, setCritVulns] = useState<CritVuln[]>([]);

  useEffect(() => {
    api.get("/health").then(()=>setHealth("ok")).catch(()=>setHealth("down"));
    api.get("/reports/summary", { params: { start_date: "2025-01-01", end_date: "2025-12-31" }}).then(r=>setSummary(r.data));
    api.get("/analytics/top-malware").then(r=>setTopMalware(r.data));
    api.get("/analytics/critical-vulns").then(r=>setCritVulns(r.data));
  }, []);

  const totalActors = new Set(summary.map(s=>s.ThreatActor)).size;
  const totalAttacks = summary.reduce((a,b)=>a + (b.Attacks||0), 0);

  return (
    <div className="container">
      <div className="grid grid-3">
        <StatCard label="API" value={health}/>
        <StatCard label="Threat Actors (2025 Summary)" value={totalActors}/>
        <StatCard label="Total Attacks (2025 Summary)" value={totalAttacks}/>
      </div>

      <div className="grid" style={{marginTop:16}}>
        <div className="card">
          <h2>Threat Summary (2025)</h2>
          <DataTable
            columns={[
              {key:"ThreatActor", label:"Threat Actor"},
              {key:"Campaigns", label:"Campaigns"},
              {key:"Attacks", label:"Attacks"},
              {key:"TargetedSectors", label:"Sectors"},
              {key:"HighestSeverity", label:"Max Severity"},
            ]}
            rows={summary}
            empty="No summary"
          />
        </div>

        <div className="grid grid-2">
          <div className="card">
            <h2>Top Malware (by attack usage)</h2>
            <DataTable
              columns={[
                {key:"malware", label:"Malware"},
                {key:"tool_type", label:"Type"},
                {key:"uses", label:"Uses"},
              ]}
              rows={topMalware}
              empty="No malware usage"
            />
          </div>
          <div className="card">
            <h2>Critical Vulnerabilities (CVSS ≥ 9)</h2>
            <DataTable
              columns={[
                {key:"cve_id", label:"CVE"},
                {key:"description", label:"Description"},
                {key:"severity_score", label:"CVSS"},
              ]}
              rows={critVulns}
              empty="No critical vulns"
            />
          </div>
        </div>
      </div>
    </div>
  );
}
