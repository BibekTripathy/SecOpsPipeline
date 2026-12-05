import { Link } from 'react-router'
import { api } from '../api'
import { ErrorBox, linkCls, Loading, PageTitle, SeverityBadge, tableWrap, td, th } from '../components/ui'
import { formatTime, useLoad, useTitle } from '../hooks'

export default function Holds() {
  useTitle('Held pushes')
  const { data, error, loading } = useLoad(() => api.holds(), 'holds')
  const holds = data?.holds ?? []

  return (
    <>
      <PageTitle>Held pushes</PageTitle>
      {error && <ErrorBox error={error} />}
      {loading && !data && <Loading />}
      {data && holds.length === 0 && (
        <p className="rounded-lg border border-dashed border-slate-300 p-8 text-center text-slate-600 dark:border-slate-700 dark:text-slate-400">
          No pushes are waiting for review.
        </p>
      )}
      {holds.length > 0 && (
        <div className={tableWrap}>
          <table className="w-full text-sm">
            <caption className="sr-only">Pushes held for review, newest first</caption>
            <thead className="border-b border-slate-200 dark:border-slate-700">
              <tr>
                <th scope="col" className={th}>Repository</th>
                <th scope="col" className={th}>Pusher</th>
                <th scope="col" className={th}>Age</th>
                <th scope="col" className={th}>Worst severity</th>
                <th scope="col" className={th}>Findings</th>
                <th scope="col" className={th}>Expires</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {holds.map((h) =>
                h.withheld ? (
                  <tr key={h.id} className="bg-amber-50 dark:bg-amber-950/40">
                    <td className={td}>
                      <Link to={`/holds/${encodeURIComponent(h.id)}`} className={`${linkCls} font-mono text-xs`}>
                        {h.id}
                      </Link>
                    </td>
                    <td className={td} colSpan={5}>
                      <span className="font-medium">
                        Withheld: this entry contained a credential (rule {h.withheld_rules.join(', ')})
                      </span>
                      <span className="text-slate-600 dark:text-slate-400"> · created {formatTime(h.created_at)}</span>
                    </td>
                  </tr>
                ) : (
                <tr key={h.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className={td}>
                    <Link to={`/holds/${encodeURIComponent(h.id)}`} className={`${linkCls} font-medium`}>
                      {h.repo}
                    </Link>
                    <div className="font-mono text-xs text-slate-600 dark:text-slate-400">{h.ref}</div>
                  </td>
                  <td className={td}>{h.pusher}</td>
                  <td className={td} title={formatTime(h.created_at)}>{h.age}</td>
                  <td className={td}><SeverityBadge severity={h.worst_severity} /></td>
                  <td className={`${td} tabular-nums`}>{h.finding_count}</td>
                  <td className={td}>{formatTime(h.expires_at)}</td>
                </tr>
                ),
              )}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
