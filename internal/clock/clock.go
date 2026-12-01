package clock

import (
	"sync"
	"time"
)

// Clock abstracts wall-clock and sleep operations so every engine, window,
// cooldown, and timeout rule can be deterministically unit-tested.
type Clock interface {
	Now() time.Time
	Unix() int64
	UnixFloat() float64
	Sleep(d time.Duration)
}

type RealClock struct{}

func (RealClock) Now() time.Time         { return time.Now() }
func (RealClock) Unix() int64            { return time.Now().Unix() }
func (RealClock) UnixFloat() float64     { return float64(time.Now().UnixNano()) / 1e9 }
func (RealClock) Sleep(d time.Duration)  { time.Sleep(d) }

type FakeClock struct {
	mu  sync.Mutex
	cur time.Time
}

func NewFakeClock(initial time.Time) *FakeClock {
	return &FakeClock{cur: initial}
}

func (f *FakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur
}

func (f *FakeClock) Unix() int64 {
	return f.Now().Unix()
}

func (f *FakeClock) UnixFloat() float64 {
	return float64(f.Now().UnixNano()) / 1e9
}

func (f *FakeClock) Set(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur = t
}

func (f *FakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur = f.cur.Add(d)
}

func (f *FakeClock) Sleep(d time.Duration) {
	f.Advance(d)
}
