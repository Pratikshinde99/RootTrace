import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import RiskCalculation from './RiskCalculation'

describe('RiskCalculation', () => {
  it('renders exact risk score and expands formula steps', () => {
    render(
      <RiskCalculation
        cvssScore={7.2}
        epssScore={0.2133}
        depth={2}
        riskScore={0.494}
        riskPriority="Medium"
        cveId="CVE-2021-23337"
      />
    )

    expect(screen.getByText('Risk Score Breakdown')).toBeInTheDocument()
    expect(screen.getByText('R = 0.4940')).toBeInTheDocument()

    const toggleBtn = screen.getByRole('button', { name: /show formula steps/i })
    fireEvent.click(toggleBtn)

    expect(screen.getByText(/S_norm = 7\.2 \/ 10 = 0\.7200/i)).toBeInTheDocument()
    expect(screen.getByText(/E\(CVE-2021-23337\) = 0\.2133/i)).toBeInTheDocument()
  })
})
