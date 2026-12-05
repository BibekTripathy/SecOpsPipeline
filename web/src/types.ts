// Shapes of the JSON API (see the gateway's API contract v1).

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export interface Session {
  user: string
  scopes: string[]
  csrf_token: string
  expires_at: string
}

export interface HoldSummary {
  id: string
  repo: string
  ref: string
  pusher: string
  created_at: string
  age: string
  worst_severity: Severity | null
  finding_count: number
  expires_at: string | null
}

export interface Commit {
  sha: string
  short: string
  author: string
  date: string
  subject: string | null
  subject_withheld: boolean
}

export interface Finding {
  severity: Severity
  rule_id: string
  scanner: string
  location: string
  summary: string
}

export type HoldState = 'pending' | 'approved' | 'rejected' | 'expired'

export interface HoldDetail {
  id: string
  repo: string
  ref: string
  old_rev: string
  new_rev: string
  pusher: string
  created_at: string
  age: string
  expires_at: string | null
  state: HoldState
  resolved_by: string | null
  resolution_note: string | null
  commits: Commit[]
  findings: Finding[]
  reasons: string[]
}

export interface DecisionResult {
  status: string
  message: string
}

export interface AuditEntry {
  time: string
  push_id: string
  repo: string
  ref: string
  actor: string
  verdict: string
  finding_count: number
  reasons: string[]
  attempt: number
  hash: string
}

export interface AuditPage {
  verification: { ok: boolean; entries: number; error: string | null }
  total: number
  page: number
  per_page: number
  entries: AuditEntry[]
}

export interface Overview {
  since: string
  released: number
  blocked: number
  held: number
  held_pending: number
  forward_pending: number
}
