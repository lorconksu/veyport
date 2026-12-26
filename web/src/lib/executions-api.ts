import { apiFetch } from './api'
import type { ExecutionFilters, ExecutionsPage, ExecutionView } from '@/types/executions'

function executionPath(id: string): string {
  if (!/^[a-zA-Z0-9_-]{1,128}$/.test(id)) throw new Error('Invalid execution ID')
  return `/executions/${encodeURIComponent(id)}`
}

export function listExecutions(filters: ExecutionFilters = {}, limit = 50, offset = 0, signal?: AbortSignal): Promise<ExecutionsPage> {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || !Number.isSafeInteger(offset) || offset < 0 || offset > 1_000_000) {
    throw new Error('Bounded execution pagination required')
  }
  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) })
  for (const [key, value] of Object.entries(filters)) {
    if (value === undefined && ['actor_id', 'node_id', 'os_user', 'policy_version', 'state', 'evidence_state'].includes(key)) continue
    if (!['actor_id', 'node_id', 'os_user', 'policy_version', 'state', 'evidence_state'].includes(key) || typeof value !== 'string' || new TextEncoder().encode(value).length > 256 || /\p{Cc}/u.test(value)) {
      throw new Error('Bounded execution filters required')
    }
    if (value) query.set(key, value)
  }
  return apiFetch(`/executions?${query}`, { signal, cache: 'no-store' })
}

export function getExecution(id: string, signal?: AbortSignal): Promise<ExecutionView> {
  return apiFetch(executionPath(id), { signal, cache: 'no-store' })
}
