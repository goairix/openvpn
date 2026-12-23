import { lazy, Suspense } from 'react'
import { Spin } from 'antd'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router'
import { SessionProvider } from '@/auth/SessionProvider'
import { adminRoutes } from '@/app/adminRoutes'
import { AppProviders } from '@/app/AppProviders'

const PersonalConnectionPage = lazy(() =>
  import('@/pages/connection/PersonalConnectionPage').then((m) => ({
    default: m.PersonalConnectionPage,
  })),
)
const AdminLayout = lazy(() =>
  import('@/layout/AdminLayout').then((m) => ({ default: m.AdminLayout })),
)

const fallback = (
  <div className="loading-panel">
    <Spin />
  </div>
)

export function App() {
  return (
    <AppProviders>
      <BrowserRouter>
        <Suspense fallback={fallback}>
          <Routes>
            <Route
              path="/"
              element={
                <SessionProvider key="personal" realm="personal">
                  <PersonalConnectionPage />
                </SessionProvider>
              }
            />
            <Route
              path="/admin"
              element={
                <SessionProvider key="admin" realm="admin">
                  <AdminLayout />
                </SessionProvider>
              }
            >
              {adminRoutes.map(({ path, Page, ...page }) => (
                <Route
                  key={path}
                  path={path}
                  element={
                    <Suspense fallback={fallback}>
                      <Page page={page} />
                    </Suspense>
                  }
                />
              ))}
              <Route index element={null} />
              <Route path="*" element={null} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </AppProviders>
  )
}
