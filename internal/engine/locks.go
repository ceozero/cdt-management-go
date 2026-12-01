package engine

import (
	"sync"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/provider/notify"
	"github.com/ceozero/cdt-management-go/internal/provider/probe"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const GroupLockTimeout = 30 * time.Second

// timedMutex is a 1-buffered semaphore supporting non-blocking TryLock and timed LockTimeout.
type timedMutex struct {
	ch chan struct{}
}

func newTimedMutex() *timedMutex {
	m := &timedMutex{ch: make(chan struct{}, 1)}
	m.ch <- struct{}{}
	return m
}

func (m *timedMutex) TryLock() bool {
	select {
	case <-m.ch:
		return true
	default:
		return false
	}
}

func (m *timedMutex) LockTimeout(d time.Duration) bool {
	if d <= 0 {
		return m.TryLock()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-m.ch:
		return true
	case <-timer.C:
		return false
	}
}

func (m *timedMutex) Unlock() {
	select {
	case m.ch <- struct{}{}:
	default:
	}
}

type awaitWindow struct {
	Slot     string
	OpenedAt float64
	Deadline float64
}

type awaitBudget struct {
	Slot        string
	UsedSeconds float64
}

// Coordinator wires all domain engines around shared Store, Providers, Clock, and fine-grained locks.
type Coordinator struct {
	Cfg    config.Config
	Store  *store.Store
	Aliyun aliyun.Client
	DDNS   cloudflare.Client
	Notify notify.Sender
	Probe  probe.Prober
	Clk    clock.Clock

	reconcileMu *timedMutex

	groupLocksMu sync.Mutex
	groupLocks   map[int64]*timedMutex

	balanceMu sync.Mutex

	awaitMu   sync.Mutex
	awaiting  map[int64]awaitWindow
	awaitUsed map[int64]awaitBudget

	trafficMu      sync.Mutex
	trafficChecked map[int64]float64

	tzMu        sync.Mutex
	tzCacheAt   float64
	tzCacheName string
	tzWarned    bool
}

func NewCoordinator(
	cfg config.Config,
	st *store.Store,
	ali aliyun.Client,
	ddns cloudflare.Client,
	ntf notify.Sender,
	clk clock.Clock,
) *Coordinator {
	if clk == nil {
		clk = clock.RealClock{}
	}
	return &Coordinator{
		Cfg:            cfg,
		Store:          st,
		Aliyun:         ali,
		DDNS:           ddns,
		Notify:         ntf,
		Probe:          probe.NewProber(4, cfg.DryRun),
		Clk:            clk,
		reconcileMu:    newTimedMutex(),
		groupLocks:     make(map[int64]*timedMutex),
		awaiting:       make(map[int64]awaitWindow),
		awaitUsed:      make(map[int64]awaitBudget),
		trafficChecked: make(map[int64]float64),
	}
}

func (c *Coordinator) shiftGroupMutex(groupID int64) *timedMutex {
	c.groupLocksMu.Lock()
	defer c.groupLocksMu.Unlock()
	m, ok := c.groupLocks[groupID]
	if !ok {
		m = newTimedMutex()
		c.groupLocks[groupID] = m
	}
	return m
}

// Triple-brake shift await window helpers

func (c *Coordinator) closeAwaitingLocked(groupID int64, now float64) {
	win, ok := c.awaiting[groupID]
	if !ok {
		return
	}
	delete(c.awaiting, groupID)
	end := min(now, win.Deadline)
	spent := max(0.0, end-win.OpenedAt)
	bud := c.awaitUsed[groupID]
	if bud.Slot != win.Slot {
		bud = awaitBudget{Slot: win.Slot, UsedSeconds: 0}
	}
	bud.UsedSeconds += spent
	c.awaitUsed[groupID] = bud
}

func (c *Coordinator) ClearShiftAwaiting(groupID int64) {
	c.awaitMu.Lock()
	defer c.awaitMu.Unlock()
	c.closeAwaitingLocked(groupID, c.Clk.UnixFloat())
}

func (c *Coordinator) MarkShiftAwaiting(groupID int64, slot string) {
	now := c.Clk.UnixFloat()
	c.awaitMu.Lock()
	defer c.awaitMu.Unlock()

	if win, ok := c.awaiting[groupID]; ok {
		// Brake 1: Active window on same slot does NOT extend deadline
		if win.Deadline > now && win.Slot == slot {
			return
		}
		c.closeAwaitingLocked(groupID, now)
	}

	bud, ok := c.awaitUsed[groupID]
	// Brake 3: Reset budget only when slot changes
	if !ok || bud.Slot != slot {
		bud = awaitBudget{Slot: slot, UsedSeconds: 0}
		c.awaitUsed[groupID] = bud
	}
	// Brake 2: Per-slot cumulative budget cap
	if bud.UsedSeconds >= float64(c.Cfg.ShiftAwaitBudget) {
		return
	}
	c.awaiting[groupID] = awaitWindow{
		Slot:     slot,
		OpenedAt: now,
		Deadline: now + float64(c.Cfg.ShiftAwaitTTL),
	}
}

func (c *Coordinator) AwaitingShiftGroups() []int64 {
	now := c.Clk.UnixFloat()
	c.awaitMu.Lock()
	defer c.awaitMu.Unlock()

	for gid, win := range c.awaiting {
		if win.Deadline <= now {
			c.closeAwaitingLocked(gid, now)
		}
	}
	ids := make([]int64, 0, len(c.awaiting))
	for gid := range c.awaiting {
		ids = append(ids, gid)
	}
	return ids
}
