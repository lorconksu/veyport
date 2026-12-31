import { fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { vi } from 'vitest'
import { ExecutionInvestigation } from '../execution-investigation'
import type { ExecutionView } from '@/types/executions'

const mocks = vi.hoisted(() => ({ listExecutions: vi.fn(), user: { id: 'user-1', role: 'viewer', capabilities: ['audit.read'] as string[] } }))
vi.mock('@/lib/executions-api', () => ({ listExecutions: mocks.listExecutions }))
vi.mock('@/hooks/use-auth', () => ({ useAuth: () => ({ user: mocks.user }) }))

const rows: ExecutionView[] = [
  {
    id: 'exec-unprepared', actor_id: 'actor-1', actor_name: 'Operator', actor_provider: 'local', actor_person_id: 'person-1', actor_subject: 'subject-1',
    node_id: 'node-1', node_name: 'host-one', requested_user: 'deploy', command_sha256: 'command-hash', command_length: 20,
    policy_version: '1', state: 'admission_failed', evidence_state: 'local', preparation: null,
    created_at: '2026-10-11T10:00:00Z', updated_at: '2026-10-11T10:00:01Z',
  },
  {
    id: 'exec-root', actor_id: 'actor-2', actor_name: 'Root task', actor_provider: 'local', actor_person_id: 'person-2', actor_subject: 'subject-2',
    node_id: 'node-2', node_name: 'host-two', requested_user: 'root', command_sha256: 'root-command-hash', command_length: 12,
    policy_version: '1', state: 'outcome_unknown', evidence_state: 'completion_unconfirmed', preparation: {
      preparation_id: 'prep-1', boot_id: 'boot-1', expires_unix_milli: 0,
      limits: { max_frame_bytes: 100, max_buffer_bytes: 100, runtime_seconds: 5, term_grace_seconds: 1, blocked_consumer_seconds: 1 },
      identity: { username: 'root', uid: 0, gid: 0, groups: [0], groups_sha256: 'groups-hash', identity_sha256: 'identity-hash', home: '/root', shell: '/bin/sh', cwd: '/root' },
    }, created_at: '2026-10-11T10:01:00Z', updated_at: '2026-10-11T10:01:01Z',
  },
]

function renderInvestigation() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={client}><ExecutionInvestigation /></QueryClientProvider>)
}

describe('ExecutionInvestigation', () => {
  beforeEach(() => {
    mocks.user = { id: 'user-1', role: 'viewer', capabilities: ['audit.read'] }
    mocks.listExecutions.mockReset().mockResolvedValue({ executions: rows, total: rows.length, limit: 50, offset: 0 })
  })

  it('distinguishes missing OS identity from a prepared root identity and separates evidence from outcome', async () => {
    renderInvestigation()
    expect(await screen.findByText('Unavailable (identity was not prepared)')).toBeInTheDocument()
    expect(screen.getByText('root · UID 0 · GID 0')).toBeInTheDocument()
    expect(screen.getByText('outcome_unknown')).toBeInTheDocument()
    expect(screen.getByText('completion_unconfirmed')).toBeInTheDocument()
  })

  it('submits bounded actor and evidence filters', async () => {
    renderInvestigation()
    fireEvent.change(await screen.findByLabelText('Actor ID'), { target: { value: 'actor-1' } })
    fireEvent.change(screen.getByLabelText('Evidence state'), { target: { value: 'completion_unconfirmed' } })
    expect(await screen.findByText('Showing 1–2 of 2')).toBeInTheDocument()
    expect(mocks.listExecutions).toHaveBeenLastCalledWith(expect.objectContaining({ actor_id: 'actor-1', evidence_state: 'completion_unconfirmed' }), 50, 0, expect.any(AbortSignal))
  })

  it('shows a loading state while records are pending', () => {
    mocks.listExecutions.mockImplementation(() => new Promise(resolve => setTimeout(() => resolve({ executions: [], total: 0, limit: 50, offset: 0 }), 25)))
    renderInvestigation()
    expect(screen.getByRole('status')).toHaveTextContent('Loading execution records')
  })

  it('shows an empty state when no executions match', async () => {
    mocks.listExecutions.mockResolvedValue({ executions: [], total: 0, limit: 50, offset: 0 })
    renderInvestigation()
    expect(await screen.findByText('No execution records match these filters.')).toBeInTheDocument()
  })

  it('hides records and stops fetching when audit access is revoked', async () => {
    const { rerender } = renderInvestigation()
    expect(await screen.findByText('exec-root')).toBeInTheDocument()
    mocks.user = { id: 'user-1', role: 'viewer', capabilities: [] }
    rerender(<QueryClientProvider client={new QueryClient()}><ExecutionInvestigation /></QueryClientProvider>)
    expect(screen.queryByText('exec-root')).not.toBeInTheDocument()
    expect(mocks.listExecutions).toHaveBeenCalledTimes(1)
  })
})
