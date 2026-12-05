import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router'
import { useAuth } from './auth'
import Layout from './components/Layout'
import { Loading } from './components/ui'
import Audit from './pages/Audit'
import HoldDetail from './pages/HoldDetail'
import Holds from './pages/Holds'
import Login from './pages/Login'
import OverviewPage from './pages/Overview'

function RequireAuth() {
  const { loading, session } = useAuth()
  const loc = useLocation()
  if (loading) return <div className="p-6"><Loading /></div>
  if (!session) return <Navigate to="/login" replace state={{ from: loc.pathname }} />
  return <Outlet />
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          <Route index element={<OverviewPage />} />
          <Route path="holds" element={<Holds />} />
          <Route path="holds/:id" element={<HoldDetail />} />
          <Route path="audit" element={<Audit />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
