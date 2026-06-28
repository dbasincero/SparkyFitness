import { describe, it, expect } from 'vitest';
import {
  UpsertWaterIntakeBodySchema,
  UpsertCheckInBodySchema,
  UpsertCustomEntryBodySchema,
  UuidParamSchema,
  DateParamSchema,
  UpdateWaterIntakeLogTimeBodySchema,
} from '../schemas/measurementSchemas.js';

/**
 * Input-validation battery for schemas/measurementSchemas.ts.
 *
 * These Zod schemas guard write paths (water intake, check-ins, custom
 * measurements). The tests confirm required fields are enforced, legacy
 * string-number coercion accepts numeric strings but rejects garbage, UUID
 * params reject non-UUID input, and the strict log-time schema rejects unknown
 * keys (mass-assignment surface).
 */

describe('UpsertWaterIntakeBodySchema', () => {
  it('accepts a valid body and coerces numeric strings to numbers', () => {
    const parsed = UpsertWaterIntakeBodySchema.parse({
      entry_date: '2024-01-01',
      change_drinks: '3',
    });
    expect(parsed.change_drinks).toBe(3);
    expect(typeof parsed.change_drinks).toBe('number');
  });

  it('rejects a missing entry_date', () => {
    expect(
      UpsertWaterIntakeBodySchema.safeParse({ change_drinks: 1 }).success
    ).toBe(false);
  });

  it('rejects a whitespace-only entry_date (trimmed to empty)', () => {
    expect(
      UpsertWaterIntakeBodySchema.safeParse({
        entry_date: '   ',
        change_drinks: 1,
      }).success
    ).toBe(false);
  });

  it('rejects a non-numeric change_drinks', () => {
    expect(
      UpsertWaterIntakeBodySchema.safeParse({
        entry_date: '2024-01-01',
        change_drinks: 'not-a-number',
      }).success
    ).toBe(false);
  });
});

describe('UpsertCheckInBodySchema (nullable optional numbers)', () => {
  it('accepts null and numeric values for measurements', () => {
    const r = UpsertCheckInBodySchema.safeParse({
      entry_date: '2024-01-01',
      weight: 80.5,
      waist: null,
      steps: '12000',
    });
    expect(r.success).toBe(true);
    if (r.success) expect(r.data.steps).toBe(12000);
  });

  it('rejects a non-numeric measurement string', () => {
    expect(
      UpsertCheckInBodySchema.safeParse({
        entry_date: '2024-01-01',
        weight: 'heavy',
      }).success
    ).toBe(false);
  });
});

describe('UpsertCustomEntryBodySchema (union value)', () => {
  it.each([[42], ['some text'], [true]])(
    'accepts value of type %s',
    (value) => {
      expect(
        UpsertCustomEntryBodySchema.safeParse({
          category_id: 'cat-1',
          value,
          entry_date: '2024-01-01',
        }).success
      ).toBe(true);
    }
  );

  it('rejects when required category_id is missing', () => {
    expect(
      UpsertCustomEntryBodySchema.safeParse({
        value: 1,
        entry_date: '2024-01-01',
      }).success
    ).toBe(false);
  });
});

describe('UuidParamSchema', () => {
  it('accepts a valid UUID', () => {
    expect(
      UuidParamSchema.safeParse({
        id: '123e4567-e89b-12d3-a456-426614174000',
      }).success
    ).toBe(true);
  });

  it.each([
    ['not-a-uuid'],
    ['123'],
    ["' OR '1'='1"],
    ['123e4567e89b12d3a456426614174000'],
  ])('rejects non-UUID id %s', (id) => {
    expect(UuidParamSchema.safeParse({ id }).success).toBe(false);
  });
});

describe('DateParamSchema', () => {
  it('requires a non-empty date', () => {
    expect(DateParamSchema.safeParse({ date: '2024-01-01' }).success).toBe(
      true
    );
    expect(DateParamSchema.safeParse({ date: '' }).success).toBe(false);
    expect(DateParamSchema.safeParse({}).success).toBe(false);
  });
});

describe('UpdateWaterIntakeLogTimeBodySchema (strict)', () => {
  it('accepts a valid ISO 8601 datetime', () => {
    expect(
      UpdateWaterIntakeLogTimeBodySchema.safeParse({
        loggedAt: '2024-01-01T08:30:00Z',
      }).success
    ).toBe(true);
  });

  it('rejects a non-datetime string', () => {
    expect(
      UpdateWaterIntakeLogTimeBodySchema.safeParse({ loggedAt: '2024-01-01' })
        .success
    ).toBe(false);
  });

  it('rejects unknown keys (mass-assignment guard via .strict())', () => {
    expect(
      UpdateWaterIntakeLogTimeBodySchema.safeParse({
        loggedAt: '2024-01-01T08:30:00Z',
        is_admin: true,
      }).success
    ).toBe(false);
  });
});
