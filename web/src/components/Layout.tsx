import { useState } from 'react'
import { NavLink, Outlet } from 'react-router'
import { useAuth } from '../auth'

const navCls = ({ isActive }: { isActive: boolean }) =>
  `rounded px-3 py-1.5 text-sm font-medium ${
    isActive
      ? 'bg-indigo-700 text-white'
      : 'text-slate-700 hover:bg-slate-200 dark:text-slate-200 dark:hover:bg-slate-800'
  }`

export default function Layout() {
  const { session, logout } = useAuth()
  const [busy, setBusy] = useState(false)

  async function onLogout() {
    setBusy(true)
    try {
      await logout()
    } catch {
      setBusy(false)
    }
  }

  return (
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-10 focus:bg-white focus:p-2 focus:text-black">
        Skip to content
      </a>
      <header className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <nav aria-label="Main" className="mx-auto flex max-w-6xl flex-wrap items-center gap-2 px-4 py-2">
          <span className="mr-3 font-semibold">Gateway reviewer</span>
          <NavLink to="/" end className={navCls}>Overview</NavLink>
          <NavLink to="/holds" className={navCls}>Held pushes</NavLink>
          <NavLink to="/audit" className={navCls}>Audit log</NavLink>
          <span className="ml-auto flex items-center gap-3 text-sm">
            <span>
              Signed in as <strong>{session?.user}</strong>
            </span>
            <button
              type="button"
              onClick={onLogout}
              disabled={busy}
              className="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-600 dark:hover:bg-slate-800"
            >
              Log out
            </button>
          </span>
        </nav>
      </header>
      <main id="main" className="mx-auto max-w-6xl px-4 py-6">
        <Outlet />
      </main>
    </>
  )
}
