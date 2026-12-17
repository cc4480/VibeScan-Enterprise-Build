/** The finding shape the ported VibeScan rule modules produce. */
export interface ScanVulnerability {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  description: string;
  evidence?: string | null;
  solution: string;
  cweId?: string | null;
  cvssScore?: number | null;
  wstgId?: string | null;
  /** Confidence 0-100 that this is a real finding, not a false positive. */
  confidence?: number | null;
}
