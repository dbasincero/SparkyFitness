import { vi, describe, it, expect, beforeEach } from 'vitest';

/**
 * Security battery for utils/uuidUtils.ts.
 *
 * isValidUuid is a routing/authorization-adjacent gate: resolveExerciseIdToUuid
 * trusts a value that passes it as a primary-key UUID and otherwise treats the
 * input as an external source id. A loose validator here could let crafted
 * strings (newlines, SQL fragments, padded UUIDs) flow into query paths, so the
 * cases below pin the validator to exact, anchored UUID matching.
 */

const { mockGetBySource } = vi.hoisted(() => ({
  mockGetBySource: vi.fn(),
}));

vi.mock('../models/exerciseRepository.js', () => ({
  default: { getExerciseBySourceAndSourceId: mockGetBySource },
  getExerciseBySourceAndSourceId: mockGetBySource,
}));

import { isValidUuid, resolveExerciseIdToUuid } from '../utils/uuidUtils.js';

describe('isValidUuid', () => {
  it('accepts canonical lowercase and uppercase UUIDs', () => {
    expect(isValidUuid('123e4567-e89b-12d3-a456-426614174000')).toBe(true);
    expect(isValidUuid('123E4567-E89B-12D3-A456-426614174000')).toBe(true);
  });

  it('rejects a UUID with surrounding whitespace or newlines (anchored match)', () => {
    const u = '123e4567-e89b-12d3-a456-426614174000';
    expect(isValidUuid(` ${u}`)).toBe(false);
    expect(isValidUuid(`${u} `)).toBe(false);
    expect(isValidUuid(`${u}\n`)).toBe(false);
    expect(isValidUuid(`${u}\nDROP TABLE users;`)).toBe(false);
  });

  it('rejects SQL-injection / path-traversal style strings', () => {
    expect(isValidUuid("' OR '1'='1")).toBe(false);
    expect(isValidUuid('1; DROP TABLE exercises;--')).toBe(false);
    expect(isValidUuid('../../etc/passwd')).toBe(false);
    expect(isValidUuid('123e4567-e89b-12d3-a456-426614174000 OR 1=1')).toBe(
      false
    );
  });

  it('rejects malformed UUIDs (wrong length, bad separators, non-hex)', () => {
    expect(isValidUuid('123e4567e89b12d3a456426614174000')).toBe(false); // no dashes
    expect(isValidUuid('123e4567-e89b-12d3-a456-42661417400')).toBe(false); // 11 in last group
    expect(isValidUuid('123e4567-e89b-12d3-a456-4266141740000')).toBe(false); // 13
    expect(isValidUuid('zzze4567-e89b-12d3-a456-426614174000')).toBe(false); // non-hex
    expect(isValidUuid('')).toBe(false);
  });

  it('rejects non-string inputs without throwing', () => {
    expect(isValidUuid(null)).toBe(false);
    expect(isValidUuid(undefined)).toBe(false);
    expect(isValidUuid(12345)).toBe(false);
    expect(isValidUuid({})).toBe(false);
  });
});

describe('resolveExerciseIdToUuid', () => {
  beforeEach(() => mockGetBySource.mockReset());

  it('returns a valid UUID unchanged without hitting the repository', async () => {
    const u = '123e4567-e89b-12d3-a456-426614174000';
    expect(await resolveExerciseIdToUuid(u, 'user-1')).toBe(u);
    expect(mockGetBySource).not.toHaveBeenCalled();
  });

  it('resolves a non-UUID source id to the per-user row id', async () => {
    mockGetBySource.mockResolvedValue({ id: 'resolved-uuid' });
    const out = await resolveExerciseIdToUuid('Barbell_Squat', 'user-1');
    expect(out).toBe('resolved-uuid');
    // The user id must scope the lookup (per-user copies of source exercises).
    expect(mockGetBySource).toHaveBeenCalledWith(
      'free-exercise-db',
      'Barbell_Squat',
      'user-1'
    );
  });

  it('throws when a non-UUID id cannot be resolved (no silent fallthrough)', async () => {
    mockGetBySource.mockResolvedValue(null);
    await expect(
      resolveExerciseIdToUuid('does-not-exist', 'user-1')
    ).rejects.toThrow(/not found or is not a valid UUID/);
  });
});
