import { describe, it, expect } from 'vitest'
import { getPriorityTier } from './priority'

describe('getPriorityTier', () => {
  it('forces Critical when KEV is active regardless of score', () => {
    expect(getPriorityTier(0.25, true)).toBe('Critical')
  })

  it('classifies score thresholds accurately', () => {
    expect(getPriorityTier(0.85)).toBe('Critical')
    expect(getPriorityTier(0.60)).toBe('High')
    expect(getPriorityTier(0.35)).toBe('Medium')
    expect(getPriorityTier(0.34)).toBe('Low')
  })
})
