export type ThreatSummary = {
  ThreatActor: string;
  Campaigns: number;
  Attacks: number;
  TargetedSectors: string | null;
  HighestSeverity: string | null;
};

export type MalwareRow = { malware: string; tool_type: string; uses: number; };

export type CritVuln = { cve_id: string; description: string; severity_score: number; };

export type Actor = { Actor_id: string; name: string; origin_country: string; motivation: string; };

export type Attack = {
  Attack_id: string; Campaign_id: string;
  date: string; method: string; severity: string;
};

export type RegisterAttackIn = {
  attack_id: string; campaign_id: string; date: string;
  method: string; severity: string; target_id: string;
};
