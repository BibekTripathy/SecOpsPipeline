import type { ReactNode } from 'react'
import type { ApiError } from '../api'
import type { Finding, Severity } from '../types'

const SEVERITY_CLASS: Record<Severity, string> = {
  critical: 'bg-red-700 text-white',
  high: 'bg-orange-600 text-white',
  medium: 'bg-amber-300 text-amber-950',
  low: 'bg-sky-200 text-sky-950',
  info: 'bg-slate-200 text-slate-800 dark:bg-slate-700 dark:text-slate-100',
}

const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }

export function severityRank(s: Severity | null): number {
  return s ? (SEVERITY_RANK[s] ?? -1) : -1
}

export function SeverityBadge({ severity }: { severity: Severity | null }) {
  if (!severity) return <span className="text-slate-500">none</span>
  const cls = SEVERITY_CLASS[severity] ?? SEVERITY_CLASS.info
  return (
    <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${cls}`}>
      {severity}
    </span>
  )
}

/**
 * What the credential's provider said about a finding. The title carries the
 * reason code (a fixed server-side enum, never secret text). Unknown with
 * "disabled" or "no_provider" means it was never checked; no status at all
 * (not a credential finding) renders an empty cell.
 */
export function VerificationBadge({ verification, reason }: Pick<Finding, 'verification'> & { reason?: string }) {
  if (!verification) return null
  const title = reason ? `verification: ${verification} (${reason})` : `verification: ${verification}`
  const base = 'inline-block rounded px-2 py-0.5 text-xs font-semibold'
  switch (verification) {
    case 'verified':
      return <span title={title} className={`${base} bg-red-700 text-white`}>verified live</span>
    case 'unverified':
      return (
        <span title={title} className={`${base} bg-slate-200 text-slate-800 dark:bg-slate-700 dark:text-slate-100`}>
          provider rejected
        </span>
      )
    case 'unknown':
      if (reason === 'disabled' || reason === 'no_provider') {
        return <span title={title} className="text-xs text-slate-500">not checked</span>
      }
      return <span title={title} className={`${base} bg-amber-300 text-amber-950`}>inconclusive</span>
    default:
      return null
  }
}

export function PageTitle({ children }: { children: ReactNode }) {
  return <h1 className="mb-4 text-2xl font-semibold">{children}</h1>
}

export function Card({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <div className={`rounded-lg border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-700 dark:bg-slate-900 ${className}`}>
      {children}
    </div>
  )
}

export function ErrorBox({ error }: { error: ApiError | string }) {
  const status = typeof error === 'string' ? 0 : error.status
  const message = typeof error === 'string' ? error : error.message
  const text = status === 403 ? 'This token lacks the review scope.' : message
  return (
    <div role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-red-900 dark:border-red-800 dark:bg-red-950 dark:text-red-100">
      {text}
    </div>
  )
}

export function Loading({ what = 'Loading' }: { what?: string }) {
  return (
    <p role="status" className="text-slate-600 dark:text-slate-400">
      {what}…
    </p>
  )
}

export const th = 'px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400'
export const td = 'px-3 py-2 align-top'
export const tableWrap = 'overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-900'
export const linkCls = 'text-indigo-700 underline hover:text-indigo-900 dark:text-indigo-300 dark:hover:text-indigo-100'
