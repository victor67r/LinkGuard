
export interface AnalyzeRequest {
  url: string
}

export interface AnalyzeResponse {
  score: number
  level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
  reasons: string[]
  domain: string
  unicodeDomain: string
  asciiDomain: string
  mixedScripts: boolean
  hasConfusableCharacters: boolean
  usesPunycode: boolean
  path: string
  query: string
  hasSuspiciousPath: boolean
  hasSuspiciousParameters: boolean
  hasExternalRedirect: boolean
  hasEncodedTraversal: boolean
  structureReasons: string[]
}

export async function analyzeUrl(url: string): Promise<AnalyzeResponse> {
  const response = await fetch('/api/analyze', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ url } satisfies AnalyzeRequest),
  })

  if (!response.ok) {
    const errorBody = await response.text()
    throw new Error(errorBody || `Error HTTP ${response.status}`)
  }

  return response.json() as Promise<AnalyzeResponse>
}
