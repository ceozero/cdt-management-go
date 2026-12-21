import { useEffect, useRef, useState } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  Check,
  LoaderCircle,
  Network,
  RefreshCw,
  TriangleAlert,
} from 'lucide-react'
import { api, post } from '../api'
import { useMask } from '../privacy'
import { clockText } from '../time'
import type { EipOperation, EipPreview, Server } from '../types'
import { Modal } from './ui'

const MASKED_PREVIEW_KEYS = new Set(['IP 资源 ID', '资源组', '共享带宽包'])
const UNSET_PREVIEW_VALUES = new Set(['', '—', '未返回', '未加入'])

type Props = {
  server: Server
  onClose: () => void
  onDone: (message: string) => void
}

const STEPS = ['核对 IP', '核对配置', '旧 IP 处理', '确认执行']

function newRequestId(): string {
  const cryptoObj = window.crypto
  if (cryptoObj && 'randomUUID' in cryptoObj) return cryptoObj.randomUUID().replace(/-/g, '')
  return Array.from({ length: 32 }, () => Math.floor(Math.random() * 16).toString(16)).join('')
}

export default function EipDialog({ server, onClose, onDone }: Props) {
  const mask = useMask()
  const [step, setStep] = useState(0)
  const [preview, setPreview] = useState<EipPreview | null>(null)
  const [loading, setLoading] = useState(true)
  const [problem, setProblem] = useState('')
  const [keepOld, setKeepOld] = useState(false)
  const [operation, setOperation] = useState<EipOperation | null>(null)
  const [pollError, setPollError] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const requestId = useRef(newRequestId())
  const timer = useRef(0)
  const aliveRef = useRef(true)
  const pollBusyRef = useRef(false)
  const pollFailCountRef = useRef(0)
  const logRef = useRef<HTMLDivElement>(null)
  const followRef = useRef(true)

  async function load(force: boolean) {
    setLoading(true)
    setProblem('')
    try {
      const data = await api<EipPreview>(
        `/api/v1/servers/${server.id}/replace-eip/preview${force ? '?force=1' : ''}`,
      )
      if (!aliveRef.current) return
      setPreview(data)
      setProblem(data.problem || '')
    } catch (err) {
      if (!aliveRef.current) return
      setProblem(err instanceof Error ? err.message : '查询失败')
    } finally {
      if (aliveRef.current) setLoading(false)
    }
  }

  useEffect(() => {
    aliveRef.current = true
    void (async () => {
      try {
        const status = await api<{ operation: EipOperation | null }>(
          `/api/v1/servers/${server.id}/replace-eip`,
        )
        if (!aliveRef.current) return
        if (status.operation?.pending) {
          setOperation(status.operation)
          setLoading(false)
          return
        }
      } catch {
        // Fallback to preview query if status check fails transiently
      }
      if (aliveRef.current) await load(false)
    })()
    return () => {
      aliveRef.current = false
      window.clearInterval(timer.current)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [server.id])

  const opEventId = operation?.event?.id ?? 0
  useEffect(() => {
    if (!operation?.pending) {
      window.clearInterval(timer.current)
      return
    }
    pollFailCountRef.current = 0
    setPollError('')
    const query = opEventId ? `?event_id=${opEventId}` : ''
    timer.current = window.setInterval(() => {
      if (pollBusyRef.current) return
      pollBusyRef.current = true
      void api<{ operation: EipOperation | null }>(`/api/v1/servers/${server.id}/replace-eip${query}`)
        .then((data) => {
          if (!aliveRef.current) return
          pollFailCountRef.current = 0
          setPollError('')
          if (data.operation) setOperation(data.operation)
        })
        .catch((err) => {
          if (!aliveRef.current) return
          pollFailCountRef.current += 1
          const msg = err instanceof Error ? err.message : '轮询失败'
          if (msg.includes('未登录') || pollFailCountRef.current >= 3) {
            setPollError(`进度刷新中断：${msg}（后台任务仍在运行，请刷新页面或重新登录后查看）`)
            window.clearInterval(timer.current)
          }
        })
        .finally(() => {
          pollBusyRef.current = false
        })
    }, 2000)
    return () => {
      window.clearInterval(timer.current)
    }
  }, [operation?.pending, opEventId, server.id])

  const logCount = operation?.event?.progress?.length ?? 0
  useEffect(() => {
    const el = logRef.current
    if (el && followRef.current) el.scrollTop = el.scrollHeight
  }, [logCount, operation?.pending])

  async function submit() {
    if (!preview) return
    setBusy(true)
    setError('')
    try {
      const data = await post<{ operation: EipOperation }>(
        `/api/v1/servers/${server.id}/replace-eip`,
        {
          request_id: requestId.current,
          expected_ip: preview.old_ip,
          confirmation: preview.confirmation,
          keep_old: keepOld,
        },
      )
      setOperation(data.operation)
    } catch (err) {
      setError(err instanceof Error ? err.message : '提交失败')
    } finally {
      setBusy(false)
    }
  }

  const ready = Boolean(preview?.confirmation)
  const fields = Object.entries(preview?.fields ?? {})

  if (operation) {
    const done = !operation.pending
    const failed = done && operation.event?.status === 'error'
    const oldShown = operation.old_ip || preview?.old_ip
    return (
      <Modal
        title="更换 IP"
        icon={<Network size={16} style={{ color: 'var(--accent)' }} />}
        onClose={onClose}
        footer={
          <>
            <span className="foot-note">
              {done ? '' : '换 IP 期间会自动暂停这台机器的启停、换班与均衡'}
            </span>
            <span className="spacer" />
            {done ? (
              <button
                className="btn primary"
                onClick={() =>
                  onDone(
                    failed
                      ? '更换 IP 失败，详情见事件'
                      : operation.old_kept
                        ? '更换 IP 成功，旧 IP 已保留，可随时回退'
                        : '更换 IP 成功',
                  )
                }
              >
                完成
              </button>
            ) : (
              <button className="btn" onClick={onClose}>
                后台继续
              </button>
            )}
          </>
        }
      >
        <div className="eip-progress-head">
          {done ? (
            failed ? (
              <TriangleAlert size={16} style={{ color: 'var(--red)' }} />
            ) : (
              <Check size={16} style={{ color: 'var(--green)' }} />
            )
          ) : (
            <LoaderCircle size={16} className="spin" />
          )}
          <strong>{operation.event?.title || '更换 IP 进行中'}</strong>
        </div>
        <div className="eip-ip-flow">
          <span className="addr-chip">{oldShown ? mask.ip(oldShown) : '—'}</span>
          <ArrowRight size={14} />
          <span className="addr-chip">
            {operation.new_ip ? mask.ip(operation.new_ip) : operation.pending ? '申请中…' : '—'}
          </span>
        </div>
        {operation.old_kept && (
          <div className="hint">
            旧 IP {mask.ip(operation.old_ip)} 未释放，仍挂在账号里（未绑定，按闲置计费）。
            在实例卡片上可以「回退」或「释放」。
          </div>
        )}
        {(operation.warning || pollError) && (
          <div className="auth-error">
            <TriangleAlert size={14} />
            {pollError || operation.warning}
          </div>
        )}
        <div
          className="eip-log"
          ref={logRef}
          onScroll={() => {
            const el = logRef.current
            if (el) followRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48
          }}
        >
          {(operation.event?.progress ?? []).map((item, index) => (
            <div className="eip-log-row" key={`${item.ts}-${index}`}>
              <span className="eip-log-time">{clockText(item.ts)}</span>
              <span>{item.text}</span>
            </div>
          ))}
          {!operation.event?.progress?.length && <div className="eip-log-row">等待执行…</div>}
        </div>
      </Modal>
    )
  }

  const currentOldIp = preview?.old_ip || server.public_ip

  return (
    <Modal
      title="更换 IP"
      icon={<Network size={16} style={{ color: 'var(--accent)' }} />}
      onClose={onClose}
      wide
      footer={
        <>
          <span className="foot-note">
            {step === 3 ? '执行期间会暂停这台机器的自动化操作' : `第 ${step + 1} / ${STEPS.length} 步`}
          </span>
          <span className="spacer" />
          {step > 0 && (
            <button className="btn" onClick={() => setStep(step - 1)} disabled={busy}>
              <ArrowLeft size={13} /> 上一步
            </button>
          )}
          {step < 3 ? (
            <button
              className="btn primary"
              onClick={() => setStep(step + 1)}
              disabled={!ready || loading}
            >
              下一步 <ArrowRight size={13} />
            </button>
          ) : (
            <button className="btn primary" onClick={() => void submit()} disabled={busy || !ready}>
              {busy ? <LoaderCircle size={13} className="spin" /> : <Network size={13} />}
              确认执行
            </button>
          )}
        </>
      }
    >
      <ol className="eip-steps">
        {STEPS.map((label, index) => (
          <li
            key={label}
            className={`eip-step${index === step ? ' on' : ''}${index < step ? ' done' : ''}`}
          >
            <span className="eip-step-num">{index < step ? <Check size={11} /> : index + 1}</span>
            {label}
          </li>
        ))}
      </ol>

      {step === 0 && (
        <>
          <div className="field">
            <label>实例</label>
            <div className="meta-line" style={{ marginTop: 0 }}>
              <strong style={{ fontSize: 13 }}>{server.label}</strong>
              <code style={{ marginLeft: 8 }}>
                {server.instance_id ? mask.id(server.instance_id) : '未填实例 ID'}
              </code>
            </div>
            <div className="hint">
              只支持绑定在 ECS 上的普通按量 IP；固定公网 IP、预付费或带宽计费的实例不支持。
            </div>
          </div>

          <div className="field">
            <label>当前公网 IP</label>
            <div className="meta-line" style={{ marginTop: 0 }}>
              <span className="addr-chip">{currentOldIp ? mask.ip(currentOldIp) : '—'}</span>
              {loading && <span className="hint">正在读取 IP 配置…</span>}
            </div>
          </div>

          {problem && (
            <div className="auth-error">
              <TriangleAlert size={14} />
              <span style={{ flex: 1 }}>{problem}</span>
              <button className="btn ghost sm" onClick={() => void load(true)} disabled={loading}>
                <RefreshCw size={12} /> 重新查询
              </button>
            </div>
          )}
        </>
      )}

      {step === 1 && (
        <>
          <div className="eip-kv">
            {fields.map(([key, value]) => {
              const displayValue =
                MASKED_PREVIEW_KEYS.has(key) && !UNSET_PREVIEW_VALUES.has(value)
                  ? mask.id(value)
                  : value
              return (
                <div className="eip-kv-row" key={key}>
                  <span className="eip-kv-key">{key}</span>
                  <span className="eip-kv-value" title={displayValue}>
                    {displayValue}
                  </span>
                </div>
              )
            })}
          </div>
          {problem && (
            <div className="auth-error" style={{ marginTop: 8 }}>
              <TriangleAlert size={14} />
              <span style={{ flex: 1 }}>{problem}</span>
            </div>
          )}
          <div className="hint">
            新 IP 配置完全参照旧 IP 的模板：独立带宽、线路、计费方式、加入的共享带宽包、资源组都跟旧 IP 一致。
          </div>
          <div style={{ marginTop: 8 }}>
            <button className="btn ghost sm" onClick={() => void load(true)} disabled={loading}>
              {loading ? <LoaderCircle size={12} className="spin" /> : <RefreshCw size={12} />}
              重新查询
            </button>
          </div>
        </>
      )}

      {step === 2 && (
        <>
          <div className="eip-choices">
            <button
              type="button"
              className={`eip-choice${keepOld ? '' : ' on'}`}
              onClick={() => setKeepOld(false)}
            >
              <span className="eip-choice-head">
                <strong>换完释放旧 IP</strong>
                {!keepOld && <Check size={14} />}
              </span>
              <span className="eip-choice-body">
                旧 IP 立即释放、停止计费。新 IP 不好用就只能再换一次。
              </span>
              <span className="eip-choice-note">省钱，适合确定要换的情况</span>
            </button>
            <button
              type="button"
              className={`eip-choice${keepOld ? ' on' : ''}`}
              onClick={() => setKeepOld(true)}
            >
              <span className="eip-choice-head">
                <strong>先保留旧 IP</strong>
                {keepOld && <Check size={14} />}
              </span>
              <span className="eip-choice-body">
                旧 IP 解绑但不释放，留在账号里当退路。之后在实例卡片上可以「回退」或「释放」。
              </span>
              <span className="eip-choice-note">旧 IP 闲置计费约 ¥0.02/小时</span>
            </button>
          </div>
          <div className="hint">
            「保留旧 IP」不是自动回退：换完先按新 IP 跑，确认没问题再释放旧 IP，有问题就点回退。
          </div>
        </>
      )}

      {step === 3 && (
        <>
          <div className="eip-kv">
            <div className="eip-kv-row">
              <span className="eip-kv-key">旧 IP</span>
              <span className="eip-kv-value">{preview?.old_ip ? mask.ip(preview.old_ip) : '—'}</span>
            </div>
            <div className="eip-kv-row">
              <span className="eip-kv-key">申请规格</span>
              <span className="eip-kv-value">
                {preview?.fields['EIP 独立带宽'] || preview?.fields['峰值带宽'] || '—'} /{' '}
                {preview?.fields['线路'] || '—'} / {preview?.fields['公网计费'] || '—'}
              </span>
            </div>
            <div className="eip-kv-row">
              <span className="eip-kv-key">旧 IP 处理</span>
              <span className="eip-kv-value">{keepOld ? '保留（可回退）' : '换完立即释放'}</span>
            </div>
            <div className="eip-kv-row">
              <span className="eip-kv-key">DDNS</span>
              <span className="eip-kv-value">换完后自动改指向新 IP</span>
            </div>
          </div>
          <div className="auth-error" style={{ background: 'transparent', border: 'none', padding: 0 }}>
            <TriangleAlert size={14} />
            切换过程中有几十秒到一两分钟的解析空窗；实例必须处于运行或已停机状态，且当前没有启停 /
            换班 / 均衡任务在跑。
          </div>
        </>
      )}

      {error && (
        <div className="auth-error">
          <TriangleAlert size={14} />
          {error}
        </div>
      )}
    </Modal>
  )
}
