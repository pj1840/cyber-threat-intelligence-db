import { useEffect, useState } from "react";
import { api } from "../api";
import DataTable from "../components/DataTable";
import type { Actor, Attack } from "../types";

export default function Entities() {
  const [actors, setActors] = useState<Actor[]>([]);
  const [attacks, setAttacks] = useState<Attack[]>([]);

  useEffect(()=>{
    api.get("/actors").then(r=>setActors(r.data));
    api.get("/attacks").then(r=>setAttacks(r.data));
  },[]);

  return (
    <div className="container grid grid-2">
      <div className="card">
        <h2>Threat Actors</h2>
        <DataTable
          columns={[
            {key:"name", label:"Name"},
            {key:"origin_country", label:"Origin"},
            {key:"motivation", label:"Motivation"},
          ]}
          rows={actors}
          empty="No actors"
        />
      </div>
      <div className="card">
        <h2>Attacks</h2>
        <DataTable
          columns={[
            {key:"Attack_id", label:"ID"},
            {key:"Campaign_id", label:"Campaign"},
            {key:"date", label:"Date", render:(r)=>String(r.date).slice(0,10)},
            {key:"method", label:"Method"},
            {key:"severity", label:"Severity"},
          ]}
          rows={attacks}
          empty="No attacks"
        />
      </div>
    </div>
  );
}
