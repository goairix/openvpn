import { BrowserRouter, Navigate, Route, Routes } from 'react-router'
import { SessionProvider } from '@/auth/SessionProvider'
import { PersonalConnectionPage } from '@/pages/connection/PersonalConnectionPage'
import { AdminLayout } from '@/layout/AdminLayout'
import { adminRoutes } from '@/app/adminRoutes'
import { AppProviders } from '@/app/AppProviders'

export function App() {
  return (
    <AppProviders>
      <BrowserRouter>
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
              <Route key={path} path={path} element={<Page page={page} />} />
            ))}
            <Route index element={null} />
            <Route path="*" element={null} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AppProviders>
  )
}
