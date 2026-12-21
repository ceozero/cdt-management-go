import { useState } from 'react'
import { Check, KeyRound, LoaderCircle, MapPin, ScanSearch, TriangleAlert } from 'lucide-react'
import { SLOW_TIMEOUT_MS, post } from '../api'
import { useMask } from '../privacy'
import { regionLabel } from '../regions'
import type { DiscoveredInstance, Server, SiteType, StopMode } from '../types'
import { Badge, Modal, Segmented, statusLabel, statusTone } from './ui'

type CredMode = 'manual' | 'reuse'

const SITE_OPTIONS: { value: SiteType; label: string }[] = [
  { value: 'china', label: '中国站' },
  { value: 'international', label: '国际站' },
]

const STOP_MODE_OPTIONS: { value: StopMode; label: string }[] = [
  { value: 'StopCharging', label: '节省停机' },
  { value: 'Stop', label: '普通停机' },
]

export default function DiscoverDialog({
  existingServers,
  onClose,
  onImported,
}: {
  existingServers: Server[]
  onClose: () => void
  onImported: (message: string) => void
}) {
  const mask = useMask()
  const reusableServers = existingServers.filter((s) => s.secret_configured)
  const [credMode, setCredMode] = useState<CredMode>(reusableServers.length > 0 ? 'reuse' : 'manual')
  const [sourceServerId, setSourceServerId] = useState<number>(reusableServers[0]?.id ?? 0)
  const [site, setSite] = useState<SiteType>('china')
  const [akId, setAkId] = useState('')
  const [akSecret, setAkSecret] = useState('')
  const [stopMode, setStopMode] = useState<StopMode>('StopCharging')

  const [scanning, setScanning] = useState(false)
  const [importing, setImporting] = useState(false)
  const [error, setError] = useState('')
  const [discovered, setDiscovered] = useState<DiscoveredInstance[] | null>(null)
  const [selected, setSelected] = useState<Record<string, boolean>>({})
  const [labels, setLabels] = useState<Record<string, string>>({})

  const keyOf = (item: DiscoveredInstance) => `${item.region_id}:${item.instance_id}`

  async function scan() {
    setError('')
    if (credMode === 'manual') {
      if (!akId.trim() || !akSecret.trim()) {
        setError('请填写完整的 AccessKey ID 与 AccessKey Secret')
        return
      }
    } else if (!sourceServerId) {
      setError('请选择要复用凭据的已有实例')
      return
    }

    setScanning(true)
    try {
      const payload =
        credMode === 'reuse'
          ? { source_server_id: sourceServerId, site }
          : { access_key_id: akId.trim(), access_key_secret: akSecret.trim(), site }
      const res = await post<{ items: DiscoveredInstance[] }>(
        '/api/v1/servers/discover',
        payload,
        SLOW_TIMEOUT_MS,
      )
      const list = res.items ?? []
      setDiscovered(list)
      const nextSel: Record<string, boolean> = {}
      const nextLbl: Record<string, string> = {}
      for (const item of list) {
        const k = keyOf(item)
        nextSel[k] = !item.already_added
        nextLbl[k] = item.instance_name || item.instance_id
      }
      setSelected(nextSel)
      setLabels(nextLbl)
    } catch (err) {
      setError(err instanceof Error ? err.message : '扫描失败')
    } finally {
      setScanning(false)
    }
  }

  const selectableItems = (discovered ?? []).filter((d) => !d.already_added)
  const chosenItems = selectableItems.filter((d) => selected[keyOf(d)])

  async function importSelected() {
    if (chosenItems.length === 0) {
      setError('请至少勾选一台待导入实例')
      return
    }
    setError('')
    setImporting(true)
    try {
      const base =
        credMode === 'reuse'
          ? { source_server_id: sourceServerId, site, stop_mode: stopMode }
          : { access_key_id: akId.trim(), access_key_secret: akSecret.trim(), site, stop_mode: stopMode }
      const res = await post<{ count: number }>('/api/v1/servers/batch', {
        ...base,
        items: chosenItems.map((d) => ({
          label: (labels[keyOf(d)] || d.instance_name || d.instance_id).trim(),
          region_id: d.region_id,
          instance_id: d.instance_id,
          quota_gb: d.quota_gb,
        })),
      })
      onImported(`已成功导入 ${res.count} 台实例`)
    } catch (err) {
      setError(err instanceof Error ? err.message : '导入失败')
    } finally {
      setImporting(false)
    }
  }

  return (
    <Modal
      title="阿里云 AK 扫描自动导入实例"
      icon={<ScanSearch size={16} style={{ color: 'var(--accent)' }} />}
      onClose={onClose}
      footer={
        <>
          <span className="foot-note">自动并发扫描香港、新加坡、东京、美西及国内常用地域</span>
          <span className="spacer" />
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className="btn primary"
            onClick={() => void importSelected()}
            disabled={importing || chosenItems.length === 0}
          >
            {importing ? <LoaderCircle size={13} className="spin" /> : <Check size={13} />}
            导入选中实例{chosenItems.length > 0 ? `（${chosenItems.length}）` : ''}
          </button>
        </>
      }
    >
      {reusableServers.length > 0 && (
        <div className="field">
          <label>凭据来源</label>
          <Segmented
            value={credMode}
            options={[
              { value: 'reuse', label: '复用已有实例凭据' },
              { value: 'manual', label: '输入新 AccessKey' },
            ]}
            onChange={(val) => {
              setCredMode(val)
              setError('')
            }}
          />
        </div>
      )}

      {credMode === 'reuse' && reusableServers.length > 0 ? (
        <div className="field">
          <label htmlFor="reuseSrv">选择已有实例（直接沿用其加密存储的 AK/SK）</label>
          <select
            id="reuseSrv"
            className="select"
            value={sourceServerId}
            onChange={(e) => {
              const id = Number(e.target.value)
              setSourceServerId(id)
              const found = reusableServers.find((s) => s.id === id)
              if (found) setSite(found.site)
            }}
          >
            {reusableServers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}（{s.access_key_masked} · {s.site === 'international' ? '国际站' : '中国站'}）
              </option>
            ))}
          </select>
        </div>
      ) : (
        <>
          <div className="field">
            <label>站点类型</label>
            <Segmented value={site} options={SITE_OPTIONS} onChange={setSite} />
          </div>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="discAk">
                <KeyRound size={12} /> AccessKey ID
              </label>
              <input
                id="discAk"
                className="input mono"
                value={akId}
                onChange={(e) => setAkId(e.target.value)}
                placeholder="LTAI5t…"
                autoComplete="off"
              />
            </div>
            <div className="field">
              <label htmlFor="discSk">
                <KeyRound size={12} /> AccessKey Secret
              </label>
              <input
                id="discSk"
                className="input mono"
                type="password"
                value={akSecret}
                onChange={(e) => setAkSecret(e.target.value)}
                placeholder="填写 AccessKey Secret"
                autoComplete="new-password"
              />
            </div>
          </div>
        </>
      )}

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ fontSize: 12, color: 'var(--muted)' }}>默认停机模式：</span>
          <Segmented value={stopMode} options={STOP_MODE_OPTIONS} onChange={setStopMode} />
        </div>
        <button className="btn primary" onClick={() => void scan()} disabled={scanning}>
          {scanning ? <LoaderCircle size={14} className="spin" /> : <ScanSearch size={14} />}
          {scanning ? '正在并发扫描地域…' : '扫描实例'}
        </button>
      </div>

      {discovered !== null && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12, color: 'var(--muted)' }}>
            <span>共扫描到 {discovered.length} 台 ECS 实例（可导入 {selectableItems.length} 台）</span>
            {selectableItems.length > 0 && (
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => {
                  const allChosen = chosenItems.length === selectableItems.length
                  const next = { ...selected }
                  for (const d of selectableItems) next[keyOf(d)] = !allChosen
                  setSelected(next)
                }}
              >
                {chosenItems.length === selectableItems.length ? '取消全选' : '全选未导入'}
              </button>
            )}
          </div>

          {discovered.length === 0 ? (
            <div className="card card-pad" style={{ textAlign: 'center', color: 'var(--muted)', fontSize: 13 }}>
              常用地域下未扫描到任何 ECS 实例
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 290, overflowY: 'auto' }}>
              {discovered.map((item) => {
                const k = keyOf(item)
                const checked = Boolean(selected[k])
                const isSpot = item.spot_strategy && item.spot_strategy !== 'NoSpot'
                return (
                  <div
                    key={k}
                    className="card"
                    style={{
                      padding: '10px 12px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 10,
                      opacity: item.already_added ? 0.6 : 1,
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={item.already_added}
                      onChange={(e) => setSelected((cur) => ({ ...cur, [k]: e.target.checked }))}
                    />
                    <div style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 4 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <input
                          className="input"
                          style={{ height: 28, padding: '2px 8px', width: 150, fontSize: 13 }}
                          value={labels[k] ?? item.instance_name}
                          disabled={item.already_added}
                          onChange={(e) => setLabels((cur) => ({ ...cur, [k]: e.target.value }))}
                        />
                        <Badge tone={statusTone(item.status)}>
                          {statusLabel(item.status, item.stopped_mode)}
                        </Badge>
                        {isSpot && <Badge tone="amber" dot={false}>抢占式</Badge>}
                        {item.already_added && <Badge tone="gray" dot={false}>已添加</Badge>}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--muted)', display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                        <code>{mask.id(item.instance_id)}</code>
                        <span>
                          <MapPin size={10} style={{ verticalAlign: -1 }} /> {regionLabel(item.region_id)}
                        </span>
                        <span>IP: {item.public_ip ? mask.ip(item.public_ip) : '无'}</span>
                        <span>配额 {item.quota_gb} GB</span>
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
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
