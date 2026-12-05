import { Link, useSearchParams } from 'react-router'
import { api } from '../api'
import { ErrorBox, Loading, PageTitle, tableWrap, td, th } from '../components/ui'
import { formatTime, useLoad, useTitle } from '../hooks'

const PER_PAGE = 50

const VERDICT_CLASS: Record<string, string> = {
  release: 'text-emerald-700 dark:text-emerald-400',
  released: 'text-emerald-700 dark:text-emerald-400',
  block: 'text-red-700 dark:text-red-400',
  blocked: 'text-red-700 dark:text-red-400',
  hold: 'text-amber-700 dark:text-amber-400',
  held: 'text-amber-700 dark:text-amber-400',
}

/** Page numbers to show: first, last, and a window around the current page. */
function pageList(current: number, last: number): (number | '…')[] {
  const keep = new Set<number>([1, last])
  for (let p = current - 2; p <= current + 2; p++) if (p >= 1 && p <= last) keep.add(p)
  const sorted = [...keep].sort((a, b) => a - b)
  const out: (number | '…')[] = []
  sorted.forEach((p, i) => {
    if (i > 0 && p - sorted[i - 1] > 1) out.push('…')
    out.push(p)
  })
  return out
}

export default function Audit() {
  useTitle('Audit log')
  const [params] = useSearchParams()
  const raw = Number.parseInt(params.get('page') ?? '1', 10)
  const page = Number.isFinite(raw) && raw >= 1 ? raw : 1
  const { data, error, loading } = useLoad(() => api.audit(page, PER_PAGE), `audit:${page}`)

  const last = data ? Math.max(1, Math.ceil(data.total / data.per_page)) : 1
  const to = (p: number) => `/audit?page=${p}`
  const pageBtn = 'rounded border px-3 py-1 text-sm'
  const idle = `${pageBtn} border-slate-300 hover:bg-slate-100 dark:border-slate-600 dark:hover:bg-slate-800`

  return (
    <>
      <PageTitle>Audit log</PageTitle>
      {error && <ErrorBox error={error} />}
      {loading && !data && <Loading />}
      {data && (
        <>
          {data.verification.ok ? (
            <p role="status" className="mb-4 rounded-lg border border-emerald-300 bg-emerald-50 p-3 font-medium text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-100">
              Chain intact: {data.verification.entries} entries
            </p>
          ) : (
            <p role="alert" className="mb-4 rounded-lg border border-red-300 bg-red-50 p-3 font-medium text-red-900 dark:border-red-800 dark:bg-red-950 dark:text-red-100">
              Chain verification failed: {data.verification.error ?? 'unknown error'}
            </p>
          )}

          {data.entries.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-300 p-8 text-center text-slate-600 dark:border-slate-700 dark:text-slate-400">
              No audit entries on this page.
            </p>
          ) : (
            <div className={tableWrap}>
              <table className="w-full text-sm">
                <caption className="sr-only">Audit log entries, newest first</caption>
                <thead className="border-b border-slate-200 dark:border-slate-700">
                  <tr>
                    <th scope="col" className={th}>Time</th>
                    <th scope="col" className={th}>Verdict</th>
                    <th scope="col" className={th}>Repository</th>
                    <th scope="col" className={th}>Ref</th>
                    <th scope="col" className={th}>Actor</th>
                    <th scope="col" className={th}>Findings</th>
                    <th scope="col" className={th}>Reasons</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.entries.map((e) =>
                    e.withheld ? (
                      <tr key={e.hash || `${e.push_id}:${e.time}:${e.attempt}`} className="bg-amber-50 dark:bg-amber-950/40">
                        <td className={`${td} whitespace-nowrap`}>{formatTime(e.time)}</td>
                        <td className={`${td} font-semibold ${VERDICT_CLASS[e.verdict] ?? ''}`}>{e.verdict}</td>
                        <td className={td} colSpan={5}>
                          <div className="font-medium">
                            Withheld: this entry contained a credential (rule {e.withheld_rules.join(', ')})
                          </div>
                          <div className="font-mono text-xs text-slate-600 dark:text-slate-400">
                            push {e.push_id} · attempt {e.attempt} · {e.finding_count} findings · {e.hash}
                          </div>
                        </td>
                      </tr>
                    ) : (
                    <tr key={e.hash || `${e.push_id}:${e.time}:${e.attempt}`}>
                      <td className={`${td} whitespace-nowrap`}>{formatTime(e.time)}</td>
                      <td className={`${td} font-semibold ${VERDICT_CLASS[e.verdict] ?? ''}`}>{e.verdict}</td>
                      <td className={td}>{e.repo}</td>
                      <td className={`${td} font-mono text-xs`}>{e.ref}</td>
                      <td className={td}>{e.actor}</td>
                      <td className={`${td} tabular-nums`}>{e.finding_count}</td>
                      <td className={td}>
                        {e.reasons.length === 0 ? (
                          '-'
                        ) : (
                          <ul className="list-disc pl-4">
                            {e.reasons.map((r, i) => (
                              <li key={i}>{r}</li>
                            ))}
                          </ul>
                        )}
                      </td>
                    </tr>
                    ),
                  )}
                </tbody>
              </table>
            </div>
          )}

          <nav aria-label="Pagination" className="mt-4 flex flex-wrap items-center gap-2">
            {data.page > 1 ? (
              <Link to={to(data.page - 1)} rel="prev" className={idle}>Previous</Link>
            ) : (
              <span className={`${pageBtn} border-transparent text-slate-400`} aria-disabled="true">Previous</span>
            )}
            {pageList(data.page, last).map((p, i) =>
              p === '…' ? (
                <span key={`gap${i}`} aria-hidden="true">…</span>
              ) : p === data.page ? (
                <span key={p} aria-current="page" className={`${pageBtn} border-indigo-700 bg-indigo-700 text-white`}>{p}</span>
              ) : (
                <Link key={p} to={to(p)} className={idle} aria-label={`Page ${p}`}>{p}</Link>
              ),
            )}
            {data.page < last ? (
              <Link to={to(data.page + 1)} rel="next" className={idle}>Next</Link>
            ) : (
              <span className={`${pageBtn} border-transparent text-slate-400`} aria-disabled="true">Next</span>
            )}
            <span className="ml-2 text-sm text-slate-600 dark:text-slate-400">
              Page {data.page} of {last} ({data.total} entries)
            </span>
          </nav>
        </>
      )}
    </>
  )
}
