export type SessionRealm = 'personal' | 'admin'

export type ApiRequest = (
  path: string,
  method?: string,
  body?: unknown,
  headers?: Record<string, string>,
  signal?: AbortSignal,
) => Promise<Response>

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly code?: string,
  ) {
    super(message)
  }
}

export function errorMessage(error: unknown, fallback = '操作失败') {
  return error instanceof Error ? error.message : fallback
}

export async function apiRequest(
  realm: SessionRealm,
  csrf: string | undefined,
  path: string,
  method = 'GET',
  body?: unknown,
  headers?: Record<string, string>,
  signal?: AbortSignal,
) {
  const response = await fetch('/api/' + path, {
    method,
    headers: {
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...headers,
      ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      'X-Session-Realm': realm,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  })
  if (!response.ok) {
    const result = await response.json().catch(() => null)
    throw new ApiError(
      response.status,
      result?.Error || '请求失败（' + response.status + '）',
      result?.Code,
    )
  }
  return response
}
