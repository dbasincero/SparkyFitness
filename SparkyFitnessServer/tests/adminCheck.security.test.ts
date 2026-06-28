import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

/**
 * Security battery for resolveIsAdmin (utils/adminCheck.ts).
 *
 * This predicate is the single gate behind the isAdmin middleware. A bug here
 * is a privilege-escalation bug, so the cases below pin down exactly what does
 * and does NOT grant admin:
 *   - the super-admin env email,
 *   - an 'admin' role on the AUTHENTICATED user,
 * and prove that ordinary users, missing ids, and the documented `||`
 * mis-parse cannot slip through.
 */

const { mockGetUserRole } = vi.hoisted(() => ({
  mockGetUserRole: vi.fn(),
}));

vi.mock('../models/userRepository.js', () => ({
  default: { getUserRole: mockGetUserRole },
  getUserRole: mockGetUserRole,
}));

import { resolveIsAdmin } from '../utils/adminCheck.js';

const ADMIN_EMAIL = 'root@example.com';

describe('resolveIsAdmin (privilege escalation guard)', () => {
  const originalAdminEmail = process.env.SPARKY_FITNESS_ADMIN_EMAIL;

  beforeEach(() => {
    mockGetUserRole.mockReset();
    process.env.SPARKY_FITNESS_ADMIN_EMAIL = ADMIN_EMAIL;
  });

  afterEach(() => {
    if (originalAdminEmail === undefined) {
      delete process.env.SPARKY_FITNESS_ADMIN_EMAIL;
    } else {
      process.env.SPARKY_FITNESS_ADMIN_EMAIL = originalAdminEmail;
    }
  });

  describe('super-admin email', () => {
    it('grants admin when the user email matches the configured super-admin email', async () => {
      mockGetUserRole.mockResolvedValue('user'); // role says non-admin...
      // ...but the super-admin email wins.
      expect(
        await resolveIsAdmin({ email: ADMIN_EMAIL, role: 'user' }, 'user-1')
      ).toBe(true);
      // The email match short-circuits before any role lookup.
      expect(mockGetUserRole).not.toHaveBeenCalled();
    });

    it('does NOT grant admin on a near-miss email (no fuzzy / case-folded match)', async () => {
      mockGetUserRole.mockResolvedValue('user');
      expect(
        await resolveIsAdmin({ email: 'ROOT@example.com' }, 'user-1')
      ).toBe(false);
      expect(
        await resolveIsAdmin({ email: 'root@example.com.evil.com' }, 'user-1')
      ).toBe(false);
    });

    it('does NOT treat an unset admin email as a wildcard', async () => {
      delete process.env.SPARKY_FITNESS_ADMIN_EMAIL;
      mockGetUserRole.mockResolvedValue('user');
      // An empty/undefined configured email must never match a user with no email.
      expect(await resolveIsAdmin({ email: undefined }, 'user-1')).toBe(false);
      expect(await resolveIsAdmin({}, 'user-1')).toBe(false);
    });
  });

  describe('role-based admin', () => {
    it('grants admin when the authenticated user role is admin', async () => {
      mockGetUserRole.mockResolvedValue('admin');
      expect(await resolveIsAdmin({ email: 'someone@x.com' }, 'user-1')).toBe(
        true
      );
    });

    it('denies a plain user role', async () => {
      mockGetUserRole.mockResolvedValue('user');
      expect(await resolveIsAdmin({ email: 'someone@x.com' }, 'user-1')).toBe(
        false
      );
    });

    it('uses the role already attached to the user object without a DB lookup', async () => {
      expect(
        await resolveIsAdmin(
          { email: 'someone@x.com', role: 'admin' },
          'user-1'
        )
      ).toBe(true);
      expect(mockGetUserRole).not.toHaveBeenCalled();
    });

    it('looks up the role of the AUTHENTICATED user id (not a spoofed one)', async () => {
      mockGetUserRole.mockResolvedValue('admin');
      await resolveIsAdmin({ email: 'someone@x.com' }, 'authed-user-id');
      expect(mockGetUserRole).toHaveBeenCalledWith('authed-user-id');
    });
  });

  describe('hardening edge cases', () => {
    it('returns false for an empty authenticated id WITHOUT calling the role lookup', async () => {
      // An empty id would make a SQL role lookup throw; the guard must short-circuit.
      expect(await resolveIsAdmin({ email: 'x@x.com' }, '')).toBe(false);
      expect(mockGetUserRole).not.toHaveBeenCalled();
    });

    it('returns false for null/undefined user with a non-admin role', async () => {
      mockGetUserRole.mockResolvedValue('user');
      expect(await resolveIsAdmin(null, 'user-1')).toBe(false);
      expect(await resolveIsAdmin(undefined, 'user-1')).toBe(false);
    });

    it('does not mis-parse a falsy role into an admin grant (the `||` precedence trap)', async () => {
      // user.role is falsy -> must fall through to the lookup, and a 'user'
      // result must remain non-admin. Regression guard for the documented
      // `user?.role || getUserRole() === 'admin'` precedence bug.
      mockGetUserRole.mockResolvedValue('user');
      expect(
        await resolveIsAdmin({ email: 'x@x.com', role: '' }, 'user-1')
      ).toBe(false);
    });
  });
});
