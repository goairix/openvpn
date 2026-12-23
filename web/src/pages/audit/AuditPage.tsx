import { useCallback, useEffect, useState } from 'react'
import { Alert } from 'antd'
import { errorMessage } from '@/api/client'
import type { AuditPageResponse } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { AuditLog } from '@/pages/audit/AuditLog'

export function AuditPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const [search, setSearch] = useState('')
  const [currentPage, setCurrentPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<AuditPageResponse>({
    Items: [],
    Total: 0,
    Page: 1,
    PageSize: 20,
  })

  const load = useCallback(
    async (nextPage: number, nextPageSize: number, query: string, signal?: AbortSignal) => {
      setLoading(true)
      setError('')
      try {
        const params = new URLSearchParams({
          page: String(nextPage),
          pageSize: String(nextPageSize),
        })
        if (query.trim()) params.set('q', query.trim())
        const response = await request(
          `audit?${params.toString()}`,
          'GET',
          undefined,
          undefined,
          signal,
        )
        const payload = (await response.json()) as AuditPageResponse
        setResult(payload)
      } catch (failure) {
        if (signal?.aborted) return
        setError(errorMessage(failure))
      } finally {
        if (!signal?.aborted) setLoading(false)
      }
    },
    [request],
  )

  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(
      () => void load(currentPage, pageSize, search, controller.signal),
      search ? 250 : 0,
    )
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [currentPage, pageSize, search, load])

  return (
    <AdminPage page={page} refresh={() => load(currentPage, pageSize, search)}>
      {error && <Alert type="error" showIcon title={error} />}
      <AuditLog
        events={result.Items}
        total={result.Total}
        page={currentPage}
        pageSize={pageSize}
        loading={loading}
        search={search}
        onSearchChange={(value) => {
          setSearch(value)
          setCurrentPage(1)
        }}
        onPageChange={(nextPage, nextPageSize) => {
          setCurrentPage(nextPage)
          setPageSize(nextPageSize)
        }}
      />
    </AdminPage>
  )
}
