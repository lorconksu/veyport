import type { User } from '@/types/api'

export function securityIdentityKey(user: User | null): string {
  return user ? JSON.stringify([user.id, user.username, user.auth_provider, user.person_id, user.totp_enabled, user.capabilities ?? [], user.roles ?? [], user.status]) : 'signed-out'
}
