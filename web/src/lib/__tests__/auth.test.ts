import { getCSRFToken, clearTokens, assignedRoles, hasCapability } from '../auth'
import type { User } from '@/types/api'

describe('auth', () => {
  beforeEach(() => {
    // Clear cookies
    document.cookie = '__Host-veyport_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; Secure'
    vi.restoreAllMocks()
  })

  describe('getCSRFToken', () => {
    it('returns empty string when no CSRF cookie is set', () => {
      expect(getCSRFToken()).toBe('')
    })

    it('returns the CSRF token from cookie', () => {
      document.cookie = '__Host-veyport_csrf=test-csrf-token-123; Path=/; Secure'
      expect(getCSRFToken()).toBe('test-csrf-token-123')
    })

    it('returns the CSRF token when multiple cookies exist', () => {
      document.cookie = 'other_cookie=abc'
      document.cookie = '__Host-veyport_csrf=my-csrf-value; Path=/; Secure'
      document.cookie = 'another=xyz'
      expect(getCSRFToken()).toBe('my-csrf-value')
    })
  })

  describe('clearTokens', () => {
    it('calls the logout endpoint', async () => {
      const mockFetch = vi.fn().mockResolvedValue({ ok: true })
      vi.stubGlobal('fetch', mockFetch)

      await clearTokens()

      expect(mockFetch).toHaveBeenCalledWith('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': '' },
        signal: expect.any(AbortSignal),
      })

      vi.unstubAllGlobals()
    })

    it.each([403, 500])('does not claim signout after server%d refuses revocation', async status => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('', { status })))
      await expect(clearTokens()).rejects.toThrow('Could not sign out. Retry.')
      vi.unstubAllGlobals()
    })

    it('reports a retryable error when fetch fails', async () => {
      const mockFetch = vi.fn().mockRejectedValue(new Error('Network error'))
      vi.stubGlobal('fetch', mockFetch)

      await expect(clearTokens()).rejects.toThrow('Could not sign out. Retry.')

      vi.unstubAllGlobals()
    })
  })
})

describe('live authority', () => {
  const admin = { id: 'u', username: 'admin', role: 'admin' } as User

  it('keeps legacy operational permissions', () => {
    expect(hasCapability(admin, 'operations.admin')).toBe(true)
    expect(hasCapability(admin, 'audit.read')).toBe(true)
    expect(hasCapability({ ...admin, role: 'viewer', terminal_access: true }, 'terminal.execute')).toBe(true)
    expect(hasCapability(null, 'nodes.read')).toBe(false)
  })

  it('honors explicit empty capabilities and does not infer authority from roles', () => {
    const revoked = { ...admin, capabilities: [], roles: ['admin', 'auditor'] } as User
    expect(hasCapability(revoked, 'operations.admin')).toBe(false)
    expect(hasCapability(revoked, 'audit.read')).toBe(false)
    expect(hasCapability({ ...admin, capabilities: undefined }, 'operations.admin')).toBe(false)
    expect(assignedRoles(revoked)).toEqual(['admin', 'auditor'])
    expect(assignedRoles(admin)).toEqual(['admin'])
    expect(assignedRoles({ ...admin, roles: [] })).toEqual([])
    expect(assignedRoles({ ...admin, roles: undefined })).toEqual([])
    expect(assignedRoles(null)).toEqual([])
  })

  it('keeps audit access separate from administration', () => {
    const reviewer = { ...admin, role: 'viewer', capabilities: ['audit.read'] } as User
    expect(hasCapability(reviewer, 'operations.admin')).toBe(false)
    expect(hasCapability(reviewer, 'audit.read')).toBe(true)
  })
})
