
import { useState } from 'react'
import {
  ShieldCheck,
  Search,
  Link,
  LockKeyhole,
  ScanSearch,
  Globe,
  ShieldAlert,
  LoaderCircle,
  AlertCircle,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
} from 'lucide-react'

import {
  analyzeUrl,
  type AnalyzeResponse,
} from './services/analysisService'

function App() {
  const [url, setUrl] = useState('')
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleAnalyze = async () => {
    if (!url.trim() || loading) return

    const trimmedUrl = url.trim()

    // Añadir HTTPS si el usuario no ha indicado un protocolo
    const normalizedUrl = /^https?:\/\//i.test(trimmedUrl)
      ? trimmedUrl
      : /^[a-z][a-z\d+.-]*:\/\//i.test(trimmedUrl)
        ? trimmedUrl
        : `https://${trimmedUrl}`

    setLoading(true)
    setError('')
    setResult(null)

    try {
      const data = await analyzeUrl(normalizedUrl)
      setResult(data)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'No se ha podido analizar la URL.'
      )
    } finally {
      setLoading(false)
    }
  }

  const handleReset = () => {
    setUrl('')
    setResult(null)
    setError('')
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  return (
    <div className="min-h-screen bg-[#080d18] text-slate-100">

      {/* HEADER */}
      <header className="border-b border-white/10">
        <div className="max-w-7xl mx-auto px-6 py-5 flex items-center justify-between">

          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-400/10 flex items-center justify-center">
              <ShieldCheck className="text-emerald-400" size={25} />
            </div>

            <span className="text-2xl font-bold tracking-tight">
              Link<span className="text-emerald-400">Guard</span>
            </span>
          </div>

          <div className="hidden sm:flex items-center gap-2 text-sm text-slate-400">
            <span className="w-2 h-2 rounded-full bg-emerald-400" />
            Protección inteligente de enlaces
          </div>

        </div>
      </header>

      {/* MAIN */}
      <main className="max-w-5xl mx-auto px-6 pt-16 pb-20">

        {!result ? (
          <>

            {/* HERO */}
            <div className="text-center">

              <div className="inline-flex items-center gap-2 px-4 py-2 rounded-full border border-emerald-400/20 bg-emerald-400/5 text-emerald-400 text-sm mb-8">
                <ScanSearch size={16} />
                Análisis inteligente de URLs
              </div>

              <h1 className="text-4xl sm:text-6xl font-bold tracking-tight leading-tight">
                ¿Es seguro este
                <span className="block text-emerald-400">
                  enlace?
                </span>
              </h1>

              <p className="mt-6 text-slate-400 text-lg max-w-2xl mx-auto leading-relaxed">
                Detecta enlaces sospechosos antes de hacer clic.
                Analizamos dominios, caracteres y patrones asociados
                a ataques de phishing.
              </p>

            </div>

            {/* ANALYSIS FORM */}
            <div className="mt-14 max-w-3xl mx-auto">

              <div className="bg-[#111a2b] border border-white/10 rounded-2xl p-3 shadow-2xl shadow-black/20">

                <div className="flex items-center gap-3 px-3">

                  <Link className="text-slate-500 shrink-0" size={21} />

                  <input
                    type="text"
                    value={url}
                    onChange={(event) => setUrl(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') handleAnalyze()
                    }}
                    placeholder="Pega aquí el enlace que quieres analizar..."
                    className="w-full bg-transparent py-4 outline-none text-slate-100 placeholder:text-slate-500"
                    disabled={loading}
                  />

                </div>

                <button
                  onClick={handleAnalyze}
                  disabled={!url.trim() || loading}
                  className="w-full mt-2 flex items-center justify-center gap-2 bg-emerald-400 hover:bg-emerald-300 disabled:opacity-40 disabled:cursor-not-allowed text-slate-950 font-semibold py-4 rounded-xl transition-colors"
                >
                  {loading ? (
                    <>
                      <LoaderCircle size={19} className="animate-spin" />
                      Analizando enlace...
                    </>
                  ) : (
                    <>
                      <Search size={19} />
                      Analizar enlace
                    </>
                  )}
                </button>

              </div>

              <div className="flex items-center justify-center gap-2 mt-5 text-xs text-slate-500">
                <LockKeyhole size={14} />
                No necesitas registrarte para analizar un enlace
              </div>

            </div>

            {/* LOADING */}
            {loading && (
              <div className="mt-10 max-w-3xl mx-auto text-center">
                <div className="inline-flex items-center gap-3 text-emerald-400">
                  <LoaderCircle size={22} className="animate-spin" />
                  <span className="text-sm font-medium">
                    Analizando la seguridad del enlace...
                  </span>
                </div>

                <p className="text-xs text-slate-500 mt-3">
                  Estamos comprobando el dominio, los caracteres y la estructura de la URL.
                </p>
              </div>
            )}

            {/* ERROR */}
            {error && (
              <div className="mt-8 max-w-3xl mx-auto bg-red-500/10 border border-red-500/20 rounded-xl p-5 flex gap-3">
                <AlertCircle className="text-red-400 shrink-0" />

                <div>
                  <h3 className="font-semibold text-red-400">
                    No se ha podido realizar el análisis
                  </h3>

                  <p className="text-sm text-slate-300 mt-1 break-words">
                    {error}
                  </p>
                </div>
              </div>
            )}

            {/* FEATURES */}
            <section className="mt-28">

              <div className="text-center mb-10">
                <h2 className="text-2xl font-bold">
                  Protección en varios niveles
                </h2>

                <p className="text-slate-400 mt-3">
                  Diferentes comprobaciones para detectar posibles amenazas.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-5">

                <FeatureCard
                  icon={<Globe size={23} />}
                  title="Análisis de dominios"
                  description="Identificación de dominios sospechosos y posibles imitaciones de marcas conocidas."
                />

                <FeatureCard
                  icon={<ShieldAlert size={23} />}
                  title="Detección de phishing"
                  description="Identificación de patrones y características habituales en enlaces fraudulentos."
                />

                <FeatureCard
                  icon={<ScanSearch size={23} />}
                  title="Análisis avanzado"
                  description="Comprobación de caracteres Unicode, parámetros y redirecciones externas."
                />

              </div>

            </section>

          </>
        ) : (

          /* RESULTS SCREEN */
          <div className="max-w-3xl mx-auto">

            {/* RESULT HEADER */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-8">

              <div>
                <div className="flex items-center gap-2 text-emerald-400 text-sm mb-2">
                  <CheckCircle2 size={17} />
                  Análisis completado
                </div>

                <h2 className="text-2xl sm:text-3xl font-bold">
                  Resultado del análisis
                </h2>

                <p className="text-sm text-slate-400 mt-2">
                  Consulta los resultados de seguridad del enlace.
                </p>
              </div>

              <button
                onClick={handleReset}
                className="flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold transition-colors shrink-0"
              >
                <RefreshCw size={18} />
                Analizar otro enlace
              </button>

            </div>

            <AnalysisResult result={result} />

            {/* BOTTOM ACTION */}
            <button
              onClick={handleReset}
              className="w-full mt-8 flex items-center justify-center gap-2 bg-[#111a2b] hover:bg-[#19263b] border border-white/10 hover:border-emerald-400/30 text-slate-200 font-semibold py-4 rounded-xl transition-colors"
            >
              <RefreshCw size={18} className="text-emerald-400" />
              Analizar otro enlace
            </button>

          </div>

        )}

      </main>

      {/* FOOTER */}
      <footer className="border-t border-white/10">
        <div className="max-w-7xl mx-auto px-6 py-7 flex flex-col sm:flex-row items-center justify-between gap-3 text-sm text-slate-500">

          <p>
            © 2026 LinkGuard. Protección inteligente de enlaces.
          </p>

          <div className="flex items-center gap-2">
            Desarrollado con seguridad en mente
            <ShieldCheck size={16} className="text-emerald-400" />
          </div>

        </div>
      </footer>

    </div>
  )
}

interface AnalysisResultProps {
  result: AnalyzeResponse
}

function AnalysisResult({ result }: AnalysisResultProps) {
  const levels = {
    LOW: {
      label: 'Riesgo bajo',
      color: 'text-emerald-400',
      background: 'bg-emerald-400/10',
      border: 'border-emerald-400/20',
      icon: <CheckCircle2 size={25} />,
    },
    MEDIUM: {
      label: 'Riesgo medio',
      color: 'text-yellow-400',
      background: 'bg-yellow-400/10',
      border: 'border-yellow-400/20',
      icon: <AlertTriangle size={25} />,
    },
    HIGH: {
      label: 'Riesgo alto',
      color: 'text-orange-400',
      background: 'bg-orange-400/10',
      border: 'border-orange-400/20',
      icon: <AlertTriangle size={25} />,
    },
    CRITICAL: {
      label: 'Riesgo crítico',
      color: 'text-red-400',
      background: 'bg-red-400/10',
      border: 'border-red-400/20',
      icon: <ShieldAlert size={25} />,
    },
  }

  const level = levels[result.level] ?? levels.MEDIUM

  return (
    <section className="max-w-3xl mx-auto">

      {/* RISK LEVEL */}
      <div className={`rounded-2xl border ${level.border} ${level.background} p-6`}>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-5">

          <div className="flex items-center gap-4">
            <div className={level.color}>
              {level.icon}
            </div>

            <div>
              <h3 className={`text-xl font-bold ${level.color}`}>
                {level.label}
              </h3>

              <p className="text-sm text-slate-400 mt-1">
                Nivel de riesgo detectado
              </p>
            </div>
          </div>

          <div className="text-left sm:text-right">
            <p className="text-4xl font-bold">
              {result.score}
              <span className="text-lg text-slate-500">/100</span>
            </p>

            <p className="text-xs text-slate-400 mt-1">
              Puntuación de riesgo
            </p>
          </div>

        </div>

        <div className="mt-6 h-2 bg-slate-800 rounded-full overflow-hidden">
          <div
            className={`h-full rounded-full ${
              result.level === 'LOW'
                ? 'bg-emerald-400'
                : result.level === 'MEDIUM'
                  ? 'bg-yellow-400'
                  : result.level === 'HIGH'
                    ? 'bg-orange-400'
                    : 'bg-red-400'
            }`}
            style={{
              width: `${Math.min(100, Math.max(0, result.score))}%`,
            }}
          />
        </div>

      </div>

      {/* DOMAIN */}
      <div className="mt-5 bg-[#111a2b] border border-white/10 rounded-2xl p-6">

        <h3 className="font-semibold mb-4 flex items-center gap-2">
          <Globe size={19} className="text-emerald-400" />
          Información del dominio
        </h3>

        <div className="space-y-3 text-sm">

          <InfoRow label="Dominio" value={result.domain} />
          <InfoRow label="Dominio Unicode" value={result.unicodeDomain} />
          <InfoRow label="Dominio ASCII" value={result.asciiDomain} />

        </div>

      </div>

      {/* DETECTIONS */}
      <div className="mt-5 bg-[#111a2b] border border-white/10 rounded-2xl p-6">

        <h3 className="font-semibold mb-4">
          Comprobaciones de seguridad
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">

          <CheckRow
            label="Scripts mezclados"
            detected={result.mixedScripts}
          />

          <CheckRow
            label="Caracteres confusables"
            detected={result.hasConfusableCharacters}
          />

          <CheckRow
            label="Uso de Punycode"
            detected={result.usesPunycode}
          />

          <CheckRow
            label="Ruta sospechosa"
            detected={result.hasSuspiciousPath}
          />

          <CheckRow
            label="Parámetros sospechosos"
            detected={result.hasSuspiciousParameters}
          />

          <CheckRow
            label="Redirección externa"
            detected={result.hasExternalRedirect}
          />

          <CheckRow
            label="Traversal codificado"
            detected={result.hasEncodedTraversal}
          />

        </div>

      </div>

      {/* REASONS */}
      <div className="mt-5 bg-[#111a2b] border border-white/10 rounded-2xl p-6">

        <h3 className="font-semibold mb-4">
          Motivos del análisis
        </h3>

        {result.reasons.length === 0 && result.structureReasons.length === 0 ? (
          <p className="text-sm text-emerald-400 flex items-center gap-2">
            <CheckCircle2 size={18} />
            No se han detectado indicadores sospechosos.
          </p>
        ) : (
          <ul className="space-y-3">
            {[...new Set([
              ...result.reasons,
              ...result.structureReasons,
            ])].map((reason, index) => (
              <li
                key={index}
                className="flex items-start gap-3 text-sm text-slate-300"
              >
                <AlertTriangle
                  size={17}
                  className="text-yellow-400 shrink-0 mt-0.5"
                />

                {reason}
              </li>
            ))}
          </ul>
        )}

      </div>

      <p className="mt-5 text-xs text-slate-500 text-center leading-relaxed">
        Este resultado se basa en análisis heurísticos. La ausencia de
        indicadores sospechosos no garantiza que un enlace sea seguro.
      </p>

    </section>
  )
}

interface InfoRowProps {
  label: string
  value: string
}

function InfoRow({ label, value }: InfoRowProps) {
  return (
    <div className="flex flex-col sm:flex-row sm:justify-between gap-1 border-b border-white/5 pb-3 last:border-0 last:pb-0">
      <span className="text-slate-500">{label}</span>
      <span className="text-slate-200 break-all sm:text-right">
        {value || 'No disponible'}
      </span>
    </div>
  )
}

interface CheckRowProps {
  label: string
  detected: boolean
}

function CheckRow({ label, detected }: CheckRowProps) {
  return (
    <div className="flex items-center gap-2 text-sm">
      {detected ? (
        <AlertTriangle size={17} className="text-yellow-400 shrink-0" />
      ) : (
        <CheckCircle2 size={17} className="text-emerald-400 shrink-0" />
      )}

      <span className="text-slate-300">{label}</span>

      <span className={`ml-auto text-xs ${
        detected ? 'text-yellow-400' : 'text-emerald-400'
      }`}>
        {detected ? 'Detectado' : 'No detectado'}
      </span>
    </div>
  )
}

interface FeatureCardProps {
  icon: React.ReactNode
  title: string
  description: string
}

function FeatureCard({ icon, title, description }: FeatureCardProps) {
  return (
    <div className="bg-[#111a2b] border border-white/10 rounded-2xl p-6 hover:border-emerald-400/30 transition-colors">

      <div className="w-12 h-12 rounded-xl bg-emerald-400/10 text-emerald-400 flex items-center justify-center mb-5">
        {icon}
      </div>

      <h3 className="text-lg font-semibold mb-3">
        {title}
      </h3>

      <p className="text-slate-400 text-sm leading-relaxed">
        {description}
      </p>

    </div>
  )
}

export default App
