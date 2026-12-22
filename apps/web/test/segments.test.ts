import { describe, expect, it } from 'vitest';
import { segmentRemovedSpans } from '../src/segments';

describe('segmentRemovedSpans', () => {
  it('sorts and merges overlapping spans while preserving their rule ids', () => {
    const result = segmentRemovedSpans('abcdefghij', [
      { start: 7, end: 20, ruleIds: ['RULE_B'] },
      { start: 2, end: 5, ruleIds: ['RULE_A'] },
      { start: 4, end: 8, ruleIds: ['RULE_C'] },
    ]);
    expect(result).toEqual([
      { kind: 'kept', text: 'ab', ruleIds: [] },
      { kind: 'removed', text: 'cdefghij', ruleIds: ['RULE_A', 'RULE_C', 'RULE_B'] },
    ]);
  });

  it('clamps out-of-range spans and ignores empty ranges', () => {
    const result = segmentRemovedSpans('hello', [
      { start: -4, end: 2, ruleIds: ['LEFT'] },
      { start: 4, end: 9, ruleIds: ['RIGHT'] },
      { start: 3, end: 3, ruleIds: ['EMPTY'] },
      { start: 12, end: 19, ruleIds: ['OUT'] },
    ]);
    expect(result).toEqual([
      { kind: 'removed', text: 'he', ruleIds: ['LEFT'] },
      { kind: 'kept', text: 'll', ruleIds: [] },
      { kind: 'removed', text: 'o', ruleIds: ['RIGHT'] },
    ]);
  });

  it('returns the original as kept text when no valid span remains', () => {
    expect(segmentRemovedSpans('safe', [])).toEqual([{ kind: 'kept', text: 'safe', ruleIds: [] }]);
  });
});
