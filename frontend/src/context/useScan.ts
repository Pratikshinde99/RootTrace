import { useContext } from 'react'
import { ScanContext, type ScanContextValue } from './scanContextDef'

export const useScan = (): ScanContextValue => {
  const ctx = useContext(ScanContext)
  if (!ctx) {
    throw new Error('useScan must be used within a ScanProvider')
  }
  return ctx
}
