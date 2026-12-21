import { useEffect, useRef, useState } from 'react'
import { ArrowLeft, ArrowRight, Check, LoaderCircle, Network, TriangleAlert } from 'lucide-react'
import { api, post } from '../api'
import { useMask } from '../privacy'
import { clockText } from '../time'
import type { EipOperation, Server } from '../types'
import { Modal } from './ui'

type Props = {
  server: Server
  action: 'rollback' | 'release'
  onClose: () => void
  onDone: (message: string) => void
}

const STEPS = ['核对影响', '确认', '执行']

const COPY = {
  rollback: {
    title: '回退 IP',
    verb: '回退',
    path: 'rollback',
    confirm: '确认回退',
    done: '回退 IP 成功',
    failed: '回退 IP 失败',
  },
  release: {
    title: '释放 IP',
    verb: '释放',
    path: 'release-old',
    confirm: '确认释放',
    done: '释放 IP 成功',
    failed: '释放 IP 失败',
  },
} as const

export default function EipActionDialog({ server, action, onClose, onDone }: Props) {
  const mask = useMask()
  const copy = COPY[action]
  const [step, setStep] = useState(0)
  const [operation, setOperation] = useState<EipOperation | null>(null)
  const [pollError, setPollError] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const timer = useRef(0)
  const aliveRef = useRef(true)
  const pollBusyRef = useRef(false)
  const pollFailCountRef = useRef(0)
  const logRef = useRef<HTMLDivElement>(null)
  const followRef = useRef(true)

  const oldIp = server.eip?.old_ip || ''
  const newIp = server.eip?.new_ip || ''
  const fromIp = action === 'rollback' ? newIp : ''
  const toIp = action === 'rollback' ? oldIp : ''

  useEffect(() => {
    aliveRef.current = true
    return () => {
      aliveRef.current = false
      window.clearInterval(timer.current)
    }
  }, [])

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
    return () => window.clearInterval(timer.current)
  }, [operation?.pending, opEventId, server.id])

  const logCount = operation?.event?.progress?.length ?? 0
  useEffect(() => {
    const el = logRef.current
    if (el && followRef.current) el.scrollTop = el.scrollHeight
  }, [logCount, operation?.pending])

  async function submit() {
    setBusy(true)
    setError('')
    try {
      const data = await post<{ operation: EipOperation }>(
        `/api/v1/servers/${server.id}/replace-eip/${copy.path}`,
      )
      setOperation(data.operation)
      setStep(2)
    } catch (err) {
      setError(err instanceof Error ? err.message : '提交失败')
    } finally {
      setBusy(false)
    }
  }

  if (operation) {
    const done = !operation.pending
    const failed = done && operation.event?.status === 'error'
    const firstIp = action === 'rollback' ? operation.new_ip || newIp : operation.old_ip || oldIp
    const secondIp = operation.old_ip || oldIp
    return (
      <Modal
        title={copy.title}
        icon={<Network size={16} style={{ color: failed ? 'var(--red)' : 'var(--accent)' }} />}
        onClose={onClose}
        footer={
          <>
            <span className="foot-note">{done ? '' : '执行期间会暂停这台机器的自动化操作'}</span>
            <span className="spacer" />
            {done ? (
              <button
                className="btn primary"
                onClick={() => onDone(failed ? `${copy.failed}，详情见事件` : copy.done)}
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
          <strong>{operation.event?.title || `${copy.verb} IP 进行中`}</strong>
        </div>
        {(operation.old_ip || operation.new_ip) && (
          <div className="eip-ip-flow">
            <span className="addr-chip">{firstIp ? mask.ip(firstIp) : '—'}</span>
            {action === 'rollback' && (
              <>
                <ArrowRight size={14} />
                <span className="addr-chip">{secondIp ? mask.ip(secondIp) : '—'}</span>
              </>
            )}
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

  return (
    <Modal
      title={copy.title}
      icon={<Network size={16} style={{ color: 'var(--accent)' }} />}
      onClose={onClose}
      footer={
        <>
          <span className="foot-note">第 {step + 1} / {STEPS.length} 步</span>
          <span className="spacer" />
          {step > 0 && (
            <button className="btn" onClick={() => setStep(step - 1)} disabled={busy}>
              <ArrowLeft size={13} /> 上一步
            </button>
          )}
          {step === 0 ? (
            <button className="btn primary" onClick={() => setStep(1)}>
              下一步 <ArrowRight size={13} />
            </button>
          ) : (
            <button className="btn primary" onClick={() => void submit()} disabled={busy}>
              {busy ? <LoaderCircle size={13} className="spin" /> : <Network size={13} />}
              {copy.confirm}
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
          </div>

          <div className="field">
            <label>{action === 'rollback' ? 'IP 变化' : '要释放的 IP'}</label>
            <div className="meta-line" style={{ marginTop: 0 }}>
              {action === 'rollback' ? (
                <>
                  <span className="addr-chip">{fromIp ? mask.ip(fromIp) : '—'}</span>
                  <ArrowRight size={14} />
                  <span className="addr-chip">{toIp ? mask.ip(toIp) : '—'}</span>
                </>
              ) : (
                <span className="addr-chip">{oldIp ? mask.ip(oldIp) : '—'}</span>
              )}
            </div>
          </div>

          <div className="field">
            <label>接下来会做什么</label>
            <div className="eip-kv">
              {action === 'rollback' ? (
                <>
                  <div className="eip-kv-row">
                    <span className="eip-kv-key">1. 解绑新 IP</span>
                    <span className="eip-kv-value">{fromIp ? mask.ip(fromIp) : '—'}</span>
                  </div>
                  <div className="eip-kv-row">
                    <span className="eip-kv-key">2. 绑回旧 IP</span>
                    <span className="eip-kv-value">{toIp ? mask.ip(toIp) : '—'}</span>
                  </div>
                  <div className="eip-kv-row">
                    <span className="eip-kv-key">3. 解析改回旧 IP</span>
                    <span className="eip-kv-value">按原记录恢复</span>
                  </div>
                  <div className="eip-kv-row">
                    <span className="eip-kv-key">4. 释放新 IP</span>
                    <span className="eip-kv-value">{fromIp ? mask.ip(fromIp) : '—'}</span>
                  </div>
                </>
              ) : (
                <>
                  <div className="eip-kv-row">
                    <span className="eip-kv-key">1. 从带宽包移出</span>
                    <span className="eip-kv-value">{oldIp ? mask.ip(oldIp) : '—'}</span>
                  </div>
                  <div className="eip-kv-row">
                    <span className="eip-kv-key">2. 释放该 IP</span>
                    <span className="eip-kv-value">停止闲置计费</span>
                  </div>
                </>
              )}
            </div>
          </div>
        </>
      )}

      {step === 1 && (
        <>
          <div className="eip-kv">
            {action === 'rollback' ? (
              <>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">新 IP</span>
                  <span className="eip-kv-value">{fromIp ? mask.ip(fromIp) : '—'}</span>
                </div>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">回退到</span>
                  <span className="eip-kv-value">{toIp ? mask.ip(toIp) : '—'}</span>
                </div>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">解析</span>
                  <span className="eip-kv-value">按原记录改回</span>
                </div>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">新 IP</span>
                  <span className="eip-kv-value">回退后释放</span>
                </div>
              </>
            ) : (
              <>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">要释放的 IP</span>
                  <span className="eip-kv-value">{oldIp ? mask.ip(oldIp) : '—'}</span>
                </div>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">新 IP</span>
                  <span className="eip-kv-value">{newIp ? mask.ip(newIp) : '—'}</span>
                </div>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">释放后</span>
                  <span className="eip-kv-value">停止计费，不能找回</span>
                </div>
                <div className="eip-kv-row">
                  <span className="eip-kv-key">解析</span>
                  <span className="eip-kv-value">不受影响</span>
                </div>
              </>
            )}
          </div>
          <div className="auth-error" style={{ background: 'transparent', border: 'none', padding: 0 }}>
            <TriangleAlert size={14} />
            {action === 'rollback'
              ? `会先把新 IP ${fromIp ? mask.ip(fromIp) : ''} 解绑，再把旧 IP ${toIp ? mask.ip(toIp) : ''} 绑回去并改回解析，整个过程有几十秒解析空窗。新 IP 随后释放，不能再找回。`
              : `${oldIp ? mask.ip(oldIp) : '旧 IP'} 释放后无法找回，也不能再回退旧 IP。在用的新 IP ${newIp ? mask.ip(newIp) : ''} 不受影响。`}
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
