import { useEffect, useId, useState } from 'react'
import { Activity, LoaderCircle, TrendingUp, TriangleAlert } from 'lucide-react'
import { api } from '../api'
import type { Server, TrafficHistory } from '../types'
import { dateTimeText, monthDayTimeText } from '../time'
import { Modal, Segmented } from './ui'

type RangeKey = '24h' | '7d' | '30d'

const RANGE_OPTIONS: { value: RangeKey; label: string }[] = [
  { value: '24h', label: '近 24 小时' },
  { value: '7d', label: '近 7 天' },
  { value: '30d', label: '近 30 天' },
]

function formatETA(hours: number | null): string {
  if (hours === null || !Number.isFinite(hours) || hours <= 0) return '平稳无增长'
  if (hours < 24) return `约 ${hours.toFixed(1)} 小时`
  const days = hours / 24
  if (days > 99) return '> 99 天'
  return `约 ${days.toFixed(1)} 天`
}

export default function TrafficChartDialog({
  server,
  onClose,
}: {
  server: Server
  onClose: () => void
}) {
  const [range, setRange] = useState<RangeKey>('24h')
  const [data, setData] = useState<TrafficHistory | null>(null)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)
  const gradId = useId().replace(/:/g, '')

  useEffect(() => {
    let cancelled = false
    setBusy(true)
    setError('')
    setHoverIdx(null)
    void api<TrafficHistory>(`/api/v1/servers/${server.id}/traffic-history?range=${range}`)
      .then((res) => {
        if (!cancelled) setData(res)
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : '读取流量历史失败')
      })
      .finally(() => {
        if (!cancelled) setBusy(false)
      })
    return () => {
      cancelled = true
    }
  }, [server.id, range])

  const points = data?.points ?? []
  const width = 620
  const height = 210
  const padL = 44
  const padR = 16
  const padT = 18
  const padB = 28
  const plotW = width - padL - padR
  const plotH = height - padT - padB

  const maxDataVal = points.reduce((acc, p) => Math.max(acc, p.used), 0)
  const thresh = data?.threshold_gb ?? server.threshold_gb
  const yMax = Math.max(1, maxDataVal * 1.12, thresh > 0 ? thresh * 1.08 : 1)
  const minTS = points.length > 0 ? points[0].ts : 0
  const maxTS = points.length > 1 ? Math.max(points[points.length - 1].ts, minTS + 60) : minTS + 60

  const xOf = (ts: number) =>
    points.length <= 1 ? padL + plotW / 2 : padL + ((ts - minTS) / (maxTS - minTS)) * plotW
  const yOf = (val: number) => padT + plotH - Math.min(1, Math.max(0, val / yMax)) * plotH

  const polyPoints = points.map((p) => `${xOf(p.ts).toFixed(1)},${yOf(p.used).toFixed(1)}`).join(' ')
  const areaPath =
    points.length >= 2
      ? `M ${xOf(points[0].ts).toFixed(1)} ${(padT + plotH).toFixed(1)} L ` +
        points.map((p) => `${xOf(p.ts).toFixed(1)} ${yOf(p.used).toFixed(1)}`).join(' L ') +
        ` L ${xOf(points[points.length - 1].ts).toFixed(1)} ${(padT + plotH).toFixed(1)} Z`
      : ''

  const threshY = thresh > 0 && thresh <= yMax ? yOf(thresh) : null
  const activePoint = hoverIdx !== null && points[hoverIdx] ? points[hoverIdx] : points[points.length - 1]

  return (
    <Modal
      title={`流量趋势与预测 · ${server.label}`}
      icon={<TrendingUp size={16} style={{ color: 'var(--accent)' }} />}
      onClose={onClose}
      footer={
        <>
          <span className="foot-note">每次巡检自动记录采样点（保留最近 35 天）</span>
          <span className="spacer" />
          <button className="btn primary" onClick={onClose}>
            关闭
          </button>
        </>
      }
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <Segmented value={range} options={RANGE_OPTIONS} onChange={setRange} />
        {activePoint && (
          <span style={{ fontSize: 12, color: 'var(--muted)' }}>
            {dateTimeText(activePoint.ts)} · <b>{activePoint.used.toFixed(2)} GB</b>
          </span>
        )}
      </div>

      {busy ? (
        <div style={{ padding: '42px 0', textAlign: 'center', color: 'var(--muted)', fontSize: 13 }}>
          <LoaderCircle size={18} className="spin" style={{ verticalAlign: -4, marginRight: 6 }} />
          正在加载流量曲线…
        </div>
      ) : error ? (
        <div className="auth-error">
          <TriangleAlert size={14} />
          {error}
        </div>
      ) : data ? (
        <>
          <div className="grid-2" style={{ gap: 10 }}>
            <div className="card card-pad" style={{ padding: '10px 14px' }}>
              <div style={{ fontSize: 11, color: 'var(--muted)' }}>当前已用 / 配额</div>
              <div style={{ fontSize: 17, fontWeight: 700, marginTop: 2 }}>
                {data.current_used_gb.toFixed(2)} <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--muted)' }}>/ {data.quota_gb} GB</span>
              </div>
            </div>
            <div className="card card-pad" style={{ padding: '10px 14px' }}>
              <div style={{ fontSize: 11, color: 'var(--muted)' }}>实时消耗流速</div>
              <div style={{ fontSize: 17, fontWeight: 700, marginTop: 2 }}>
                {data.rate_gb_per_hour.toFixed(2)} <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--muted)' }}>GB / 小时</span>
              </div>
            </div>
            <div className="card card-pad" style={{ padding: '10px 14px' }}>
              <div style={{ fontSize: 11, color: 'var(--muted)' }}>近 24 小时净增</div>
              <div style={{ fontSize: 17, fontWeight: 700, marginTop: 2 }}>
                +{data.delta_24h_gb.toFixed(2)} <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--muted)' }}>GB</span>
              </div>
            </div>
            <div className="card card-pad" style={{ padding: '10px 14px' }}>
              <div style={{ fontSize: 11, color: 'var(--muted)' }}>预计触达限流线（余 {data.remaining_gb.toFixed(1)} GB）</div>
              <div style={{ fontSize: 16, fontWeight: 700, marginTop: 2, color: data.eta_hours !== null && data.eta_hours < 24 ? 'var(--amber)' : 'var(--ink)' }}>
                {formatETA(data.eta_hours)}
              </div>
            </div>
          </div>

          <div className="card" style={{ padding: '12px 10px 8px', overflow: 'hidden' }}>
            {points.length === 0 ? (
              <div style={{ padding: '36px 0', textAlign: 'center', color: 'var(--muted)', fontSize: 13 }}>
                <Activity size={16} style={{ verticalAlign: -3, marginRight: 6 }} />
                暂无采样记录，首次刷新实例流量后自动生成
              </div>
            ) : (
              <svg
                viewBox={`0 0 ${width} ${height}`}
                style={{ width: '100%', height: 'auto', display: 'block', userSelect: 'none' }}
                onMouseLeave={() => setHoverIdx(null)}
              >
                <defs>
                  <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.28" />
                    <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
                  </linearGradient>
                </defs>

                {[0, 0.5, 1].map((ratio) => {
                  const y = padT + plotH * (1 - ratio)
                  const labelVal = (yMax * ratio).toFixed(ratio === 0 ? 0 : 1)
                  return (
                    <g key={ratio}>
                      <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="var(--border)" strokeDasharray="3 3" />
                      <text x={padL - 6} y={y + 4} textAnchor="end" fontSize="10" fill="var(--muted)">
                        {labelVal}G
                      </text>
                    </g>
                  )
                })}

                {threshY !== null && (
                  <g>
                    <line
                      x1={padL}
                      y1={threshY}
                      x2={width - padR}
                      y2={threshY}
                      stroke="var(--red)"
                      strokeWidth="1.2"
                      strokeDasharray="5 4"
                    />
                    <text x={width - padR - 2} y={Math.max(12, threshY - 4)} textAnchor="end" fontSize="10" fill="var(--red)">
                      阈值 {thresh}G
                    </text>
                  </g>
                )}

                {areaPath && <path d={areaPath} fill={`url(#${gradId})`} />}
                {points.length >= 2 && (
                  <polyline
                    fill="none"
                    stroke="var(--accent)"
                    strokeWidth="2.2"
                    strokeLinejoin="round"
                    strokeLinecap="round"
                    points={polyPoints}
                  />
                )}

                {points.map((p, idx) => {
                  const cx = xOf(p.ts)
                  const cy = yOf(p.used)
                  const isHovered = hoverIdx === idx || (hoverIdx === null && idx === points.length - 1)
                  return (
                    <g key={`${p.ts}-${idx}`}>
                      <circle
                        cx={cx}
                        cy={cy}
                        r={isHovered ? 4.5 : points.length <= 24 ? 2.6 : 0}
                        fill="var(--accent)"
                      />
                      <rect
                        x={cx - Math.max(8, plotW / Math.max(points.length, 2) / 2)}
                        y={padT}
                        width={Math.max(16, plotW / Math.max(points.length, 2))}
                        height={plotH}
                        fill="transparent"
                        onMouseEnter={() => setHoverIdx(idx)}
                      />
                    </g>
                  )
                })}

                {points.length >= 1 && (
                  <>
                    <text x={padL} y={height - 6} textAnchor="start" fontSize="10" fill="var(--muted)">
                      {monthDayTimeText(points[0].ts)}
                    </text>
                    {points.length >= 2 && (
                      <text x={width - padR} y={height - 6} textAnchor="end" fontSize="10" fill="var(--muted)">
                        {monthDayTimeText(points[points.length - 1].ts)}
                      </text>
                    )}
                  </>
                )}
              </svg>
            )}
          </div>
        </>
      ) : null}
    </Modal>
  )
}
