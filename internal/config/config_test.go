package config

import "testing"

func TestLoadClampingAndGraceOrder(t *testing.T) {
	env := map[string]string{
		"CDT_RECONCILE_INTERVAL":    "5",
		"CDT_SHIFT_TIMEOUT_MINUTES": "6",
		"CDT_DUTY_STALL_SECONDS":    "180",
		"CDT_DUTY_START_GRACE":      "480",
		"CDT_SHIFT_AWAIT_INTERVAL":  "1",
		"CDT_SHIFT_AWAIT_TTL":       "10",
		"CDT_SHIFT_AWAIT_BUDGET":    "20",
		"CDT_DRY_RUN":               "1",
		"CDT_MOCK_OP_DELAY":         "-5",
	}
	cfg := Load(func(k string) string { return env[k] })

	if cfg.ReconcileInterval != 30 {
		t.Fatalf("expected ReconcileInterval clamped to 30, got %d", cfg.ReconcileInterval)
	}
	// 6*60 - 60 = 300, tightened below 480 so failover triggers before 6m timeout
	if cfg.DutyStartGrace != 300 {
		t.Fatalf("expected DutyStartGrace tightened to 300, got %d", cfg.DutyStartGrace)
	}
	if cfg.GraceOrderBroken {
		t.Fatalf("expected GraceOrderBroken=false when timeout=6m")
	}
	if cfg.ShiftAwaitInterval != 5 || cfg.ShiftAwaitTTL != 60 || cfg.ShiftAwaitBudget != 60 {
		t.Fatalf("unexpected await clamping: %+v", cfg)
	}
	if !cfg.DryRun || cfg.MockOpDelaySec != 0 {
		t.Fatalf("unexpected dry-run config: dry=%v delay=%v", cfg.DryRun, cfg.MockOpDelaySec)
	}

	// Broken order case: timeout=2m (120s) <= stall=180s
	env["CDT_SHIFT_TIMEOUT_MINUTES"] = "2"
	cfg2 := Load(func(k string) string { return env[k] })
	if cfg2.DutyStartGrace != 180 || !cfg2.GraceOrderBroken {
		t.Fatalf("expected DutyStartGrace=180 and GraceOrderBroken=true, got grace=%d broken=%v",
			cfg2.DutyStartGrace, cfg2.GraceOrderBroken)
	}
}
