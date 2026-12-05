export type PriorityTier = 'Critical' | 'High' | 'Medium' | 'Low'

export function getPriorityTier(score: number, isKev = false): PriorityTier {
  if (isKev || score >= 0.85) return 'Critical'
  if (score >= 0.60) return 'High'
  if (score >= 0.35) return 'Medium'
  return 'Low'
}
