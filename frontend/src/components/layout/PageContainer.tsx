import React from 'react'

interface PageContainerProps {
  children: React.ReactNode
  className?: string
}

export default function PageContainer({ children, className = '' }: PageContainerProps) {
  return (
    <div className={`w-full max-w-7xl mx-auto py-6 pb-24 md:pb-16 ${className}`}>
      {children}
    </div>
  )
}
