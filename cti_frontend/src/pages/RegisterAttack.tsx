import { useState } from "react";
import { api } from "../api";
import type { RegisterAttackIn } from "../types";

export default function RegisterAttack() {
  const [form, setForm] = useState<RegisterAttackIn>({
    attack_id:"A_203", campaign_id:"C_101", date:"2025-03-15",
    method:"DDoS Attack", severity:"High", target_id:"T_302"
  });
  const [result, setResult] = useState<string>("");

  const onChange = (k: keyof RegisterAttackIn) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm({...form, [k]: e.target.value});

  const submit = async () => {
    setResult("Submitting…");
    try {
      const { data } = await api.post("/ops/register-attack", form);
      setResult(data?.result || "ok");
    } catch (e:any) {
      setResult("Error: " + (e?.response?.data?.detail || e.message));
    }
  };

  return (
    <div className="container">
      <div className="card">
        <h2>Register New Attack (Stored Procedure)</h2>
        <div className="grid grid-3">
          <label>Attack ID<input className="input" value={form.attack_id} onChange={onChange("attack_id")}/></label>
          <label>Campaign ID<input className="input" value={form.campaign_id} onChange={onChange("campaign_id")}/></label>
          <label>Date (YYYY-MM-DD)<input className="input" value={form.date} onChange={onChange("date")}/></label>
          <label>Method<input className="input" value={form.method} onChange={onChange("method")}/></label>
          <label>Severity<input className="input" value={form.severity} onChange={onChange("severity")}/></label>
          <label>Target ID<input className="input" value={form.target_id} onChange={onChange("target_id")}/></label>
        </div>
        <div style={{marginTop:12, display:"flex", gap:8}}>
          <button className="btn" onClick={submit}>Call Procedure</button>
          <span className="help">{result}</span>
        </div>
      </div>
    </div>
  );
}
