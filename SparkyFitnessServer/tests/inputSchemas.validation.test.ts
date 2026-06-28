import { describe, it, expect } from 'vitest';
import {
  CreateCustomSymptomBodySchema,
  CreateSymptomEntryBodySchema,
} from '../schemas/symptomSchemas.js';
import {
  CheckInPhotoUploadParamSchema,
  CheckInPhotoIdParamSchema,
  PhotoTypeSchema,
} from '../schemas/checkInPhotoSchemas.js';
import {
  optionalNullableNumber,
  nullableInt,
} from '../schemas/schema.utils.js';

/**
 * Input-validation battery across symptom, check-in-photo, and shared schema
 * utilities. Confirms enum/range/format constraints actually reject bad input:
 * bounded medical fields (bristol 1-7), enum membership (scale_type, photo
 * type), strict date format (YYYY-MM-DD), UUID format, and the numeric
 * helper types.
 */

describe('CreateCustomSymptomBodySchema', () => {
  it('requires a non-empty name', () => {
    expect(CreateCustomSymptomBodySchema.safeParse({ name: '' }).success).toBe(
      false
    );
    expect(CreateCustomSymptomBodySchema.safeParse({}).success).toBe(false);
    expect(
      CreateCustomSymptomBodySchema.safeParse({ name: 'Nausea' }).success
    ).toBe(true);
  });

  it('rejects an out-of-enum scale_type', () => {
    expect(
      CreateCustomSymptomBodySchema.safeParse({
        name: 'X',
        scale_type: 'logarithmic',
      }).success
    ).toBe(false);
    expect(
      CreateCustomSymptomBodySchema.safeParse({
        name: 'X',
        scale_type: '1-10',
      }).success
    ).toBe(true);
  });
});

describe('CreateSymptomEntryBodySchema', () => {
  const base = { symptom_name_snapshot: 'Headache' };

  it('requires a non-empty symptom_name_snapshot', () => {
    expect(
      CreateSymptomEntryBodySchema.safeParse({ symptom_name_snapshot: '' })
        .success
    ).toBe(false);
  });

  it.each([[0], [8], [3.5], [-1]])(
    'rejects out-of-range / non-integer bristol_type %s',
    (bristol_type) => {
      expect(
        CreateSymptomEntryBodySchema.safeParse({ ...base, bristol_type })
          .success
      ).toBe(false);
    }
  );

  it('accepts bristol_type within 1..7', () => {
    expect(
      CreateSymptomEntryBodySchema.safeParse({ ...base, bristol_type: 4 })
        .success
    ).toBe(true);
  });

  it('rejects a non-UUID medication_id', () => {
    expect(
      CreateSymptomEntryBodySchema.safeParse({
        ...base,
        medication_id: 'not-a-uuid',
      }).success
    ).toBe(false);
  });

  it('allows null severity (nullable optional)', () => {
    expect(
      CreateSymptomEntryBodySchema.safeParse({ ...base, severity: null })
        .success
    ).toBe(true);
  });
});

describe('check-in photo param schemas', () => {
  it('enforces YYYY-MM-DD date format', () => {
    expect(
      CheckInPhotoUploadParamSchema.safeParse({
        date: '2024-01-01',
        type: 'front',
      }).success
    ).toBe(true);
    for (const date of ['2024-1-1', '01-01-2024', '2024/01/01', 'today']) {
      expect(
        CheckInPhotoUploadParamSchema.safeParse({ date, type: 'front' }).success
      ).toBe(false);
    }
  });

  it('restricts photo type to front/back/side', () => {
    expect(PhotoTypeSchema.safeParse('front').success).toBe(true);
    expect(PhotoTypeSchema.safeParse('top').success).toBe(false);
    expect(PhotoTypeSchema.safeParse('').success).toBe(false);
  });

  it('requires a UUID id', () => {
    expect(
      CheckInPhotoIdParamSchema.safeParse({
        id: '123e4567-e89b-12d3-a456-426614174000',
      }).success
    ).toBe(true);
    expect(CheckInPhotoIdParamSchema.safeParse({ id: '42' }).success).toBe(
      false
    );
  });
});

describe('schema.utils numeric helpers', () => {
  it('optionalNullableNumber accepts number, null, and undefined but not strings', () => {
    expect(optionalNullableNumber.safeParse(5).success).toBe(true);
    expect(optionalNullableNumber.safeParse(null).success).toBe(true);
    expect(optionalNullableNumber.safeParse(undefined).success).toBe(true);
    expect(optionalNullableNumber.safeParse('5').success).toBe(false);
  });

  it('nullableInt rejects non-integers', () => {
    expect(nullableInt.safeParse(3).success).toBe(true);
    expect(nullableInt.safeParse(null).success).toBe(true);
    expect(nullableInt.safeParse(3.5).success).toBe(false);
  });
});
