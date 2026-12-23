import { useCallback, useEffect, useRef, useState } from 'react'
import { Alert, Button, Space } from 'antd'
import { errorMessage } from '@/api/client'
import { downloadFile } from '@/api/download'
import type { AuditPageResponse } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { AuditLog } from '@/pages/audit/AuditLog'

export function AuditPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const [search, setSearch] = useState('')
  const [actionFilter, setActionFilter] = useState('')
  const [fromTime, setFromTime] = useState('')
  const [toTime, setToTime] = useState('')
  const [currentPage, setCurrentPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [loading, setLoading] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [error, setError] = useState('')
  const loadAbortRef = useRef<AbortController | null>(null)
  const [result, setResult] = useState<AuditPageResponse>({
    Items: [],
    Total: 0,
    Page: 1,
    PageSize: 20,
  })

  const buildFilterParams = useCallback(
    (includePaging: boolean) => {
      const params = new URLSearchParams()
      if (includePaging) {
        params.set('page', String(currentPage))
        params.set('pageSize', String(pageSize))
      }
      if (search.trim()) params.set('q', search.trim())
      if (actionFilter) params.set('action', actionFilter)
      if (fromTime) {
        const parsed = new Date(fromTime)
        if (!Number.isNaN(parsed.getTime())) params.set('from', parsed.toISOString())
      }
      if (toTime) {
        const parsed = new Date(toTime)
        if (!Number.isNaN(parsed.getTime())) {
          if (parsed.getSeconds() === 0 && parsed.getMilliseconds() === 0) {
            parsed.setSeconds(59, 999)
          }
          params.set('to', parsed.toISOString())
        }
      }
      return params
    },
    [actionFilter, currentPage, fromTime, pageSize, search, toTime],
  )

  const load = useCallback(async () => {
    loadAbortRef.current?.abort()
    const controller = new AbortController()
    loadAbortRef.current = controller
    setLoading(true)
    setError('')
    try {
      const params = buildFilterParams(true)
      const response = await request(
        `audit?${params.toString()}`,
        'GET',
        undefined,
        undefined,
        controller.signal,
      )
      const payload = (await response.json()) as AuditPageResponse
      if (!controller.signal.aborted) setResult(payload)
    } catch (failure) {
      if (controller.signal.aborted) return
      setError(errorMessage(failure))
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }, [buildFilterParams, request])

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), search ? 250 : 0)
    return () => {
      window.clearTimeout(timer)
      loadAbortRef.current?.abort()
    }
  }, [load, search])

  const handleExport = async (format: 'csv' | 'json') => {
    setExporting(true)
    setError('')
    try {
      const params = buildFilterParams(false)
      params.set('format', format)
      const resp = await request(`audit/export?${params.toString()}`, 'GET')
      await downloadFile(resp, `audit.${format}`)
    } catch (failure) {
      setError(errorMessage(failure, '导出审计日志失败'))
    } finally {
      setExporting(false)
    }
  }

  return (
    <AdminPage
      page={page}
      refresh={() => load()}
      actions={
        <Space>
          <Button loading={exporting} onClick={() => void handleExport('csv')}>
            导出 CSV
          </Button>
          <Button loading={exporting} onClick={() => void handleExport('json')}>
            导出 JSON
          </Button>
        </Space>
      }
    >
      {error && <Alert type="error" showIcon title={error} />}
      <AuditLog
        events={result.Items}
        total={result.Total}
        page={currentPage}
        pageSize={pageSize}
        loading={loading}
        search={search}
        actionFilter={actionFilter}
        fromTime={fromTime}
        toTime={toTime}
        onSearchChange={(value) => {
          setSearch(value)
          setCurrentPage(1)
        }}
        onActionFilterChange={(value) => {
          setActionFilter(value)
          setCurrentPage(1)
        }}
        onFromTimeChange={(value) => {
          setFromTime(value)
          setCurrentPage(1)
        }}
        onToTimeChange={(value) => {
          setToTime(value)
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
