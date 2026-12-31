import { listExecutions, getExecution } from '../executions-api'

const mockFetch = vi.fn<typeof fetch>()
function response(body: unknown, status = 200): Response { return new Response(JSON.stringify(body), { status }) }

beforeEach(() => {
  vi.stubGlobal('fetch', mockFetch)
  mockFetch.mockReset()
})
afterEach(() => {
  vi.unstubAllGlobals()
})

it('returns execution metadata, preserving null preparation and real root identity', async () => {
  const denied = { id: 'denied', preparation: null }
  mockFetch.mockResolvedValueOnce(response({ executions: [denied], total: 1, limit: 10, offset: 2 }))
    .mockResolvedValueOnce(response({ id: 'root', preparation: { identity: { uid: 0, username: 'root' } } }))
  const page = await listExecutions({ actor_id: 'person one', state: 'denied' }, 10, 2)
  expect(page.executions[0].preparation).toBeNull()
  const detail = await getExecution('root')
  expect(detail.preparation?.identity.uid).toBe(0)
  expect(mockFetch.mock.calls[0][0]).toBe('/api/executions?limit=10&offset=2&actor_id=person+one&state=denied')
  expect(mockFetch.mock.calls.every(call => call[1]?.cache === 'no-store')).toBe(true)
})

it('rejects malformed execution IDs, filters and pagination before HTTP', () => {
  expect(() => getExecution('../users')).toThrow('ID')
  expect(() => listExecutions({ state: '\n' })).toThrow('filters')
  expect(() => listExecutions({}, 0)).toThrow('pagination')
  expect(mockFetch).not.toHaveBeenCalled()
})
