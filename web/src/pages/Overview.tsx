import { Link } from 'react-router'
import { api } from '../api'
import { Card, ErrorBox, linkCls, Loading, PageTitle } from '../components/ui'
import { formatTime, useLoad, useTitle } from '../hooks'

function Stat({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <Card>
      <dt className="text-sm text-slate-600 dark:text-slate-400">{label}</dt>
      <dd className={`mt-1 text-3xl font-semibold tabular-nums ${tone}`}>{value}</dd>
    </Card>
  )
}

export default function OverviewPage() {
  useTitle('Overview')
  const { data, error, loading } = useLoad(() => api.overview(), 'overview')

  return (
    <>
      <PageTitle>Overview</PageTitle>
      {error && <ErrorBox error={error} />}
      {loading && !data && <Loading />}
      {data && (
        <>
          <p className="mb-3 text-sm text-slate-600 dark:text-slate-400">
            Push verdicts since {formatTime(data.since)} (counted since the gateway started).
          </p>
          <dl className="grid gap-4 sm:grid-cols-3">
            <Stat label="Released" value={data.released} tone="text-emerald-700 dark:text-emerald-400" />
            <Stat label="Blocked" value={data.blocked} tone="text-red-700 dark:text-red-400" />
            <Stat label="Held" value={data.held} tone="text-amber-700 dark:text-amber-400" />
          </dl>
          <h2 className="mb-3 mt-8 text-lg font-semibold">Needs attention</h2>
          <dl className="grid gap-4 sm:grid-cols-2">
            <Card>
              <dt className="text-sm text-slate-600 dark:text-slate-400">Held, awaiting review</dt>
              <dd className="mt-1 text-3xl font-semibold tabular-nums">{data.held_pending}</dd>
              <dd className="mt-2">
                <Link to="/holds" className={linkCls}>
                  Review held pushes
                </Link>
              </dd>
            </Card>
            <Card>
              <dt className="text-sm text-slate-600 dark:text-slate-400">Approved, pending forwarding</dt>
              <dd className="mt-1 text-3xl font-semibold tabular-nums">{data.forward_pending}</dd>
              <dd className="mt-2">
                <Link to="/audit" className={linkCls}>
                  View audit log
                </Link>
              </dd>
            </Card>
          </dl>
        </>
      )}
    </>
  )
}
