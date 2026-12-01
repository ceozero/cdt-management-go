package engine

import (
	"fmt"

	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	OwnerKeepalive = "keepalive"
	OwnerShift     = "group" // Frontend contract requires "group", NOT "shift"
	OwnerBalance   = "balance"
)

var OwnerLabels = map[string]string{
	OwnerKeepalive: "单机保活",
	OwnerShift:     "联合换班",
	OwnerBalance:   "流量均衡",
}

type ManagedInfo struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Active      bool   `json:"active"`
	GroupID     int64  `json:"group_id,omitempty"`
	KeepaliveID int64  `json:"keepalive_id,omitempty"`
	Duty        *bool  `json:"duty,omitempty"` // Only present when Kind == "balance"
}

// ManagedMap builds server_id -> ManagedInfo with priority: shift ("group") > balance > keepalive.
func (c *Coordinator) ManagedMap() (map[int64]*ManagedInfo, error) {
	managed := make(map[int64]*ManagedInfo)

	balGroups, err := c.Store.ListBalanceGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range balGroups {
		var dutyID int64
		if st, _ := c.Store.GetBalanceState(g.ID); st != nil {
			dutyID = st.DutyServerID
		}
		for _, m := range g.Members {
			if !m.Enabled {
				continue
			}
			isDuty := m.ServerID == dutyID
			managed[m.ServerID] = &ManagedInfo{
				Kind:    OwnerBalance,
				GroupID: g.ID,
				Name:    g.Name,
				Active:  g.Enabled,
				Duty:    &isDuty,
			}
		}
	}

	shiftGroups, err := c.Store.ListShiftGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range shiftGroups {
		for _, m := range g.Members {
			if !m.Enabled {
				continue
			}
			managed[m.ServerID] = &ManagedInfo{
				Kind:    OwnerShift,
				GroupID: g.ID,
				Name:    g.Name,
				Active:  g.Enabled,
			}
		}
	}

	keepalives, err := c.Store.ListKeepalives()
	if err != nil {
		return nil, err
	}
	for _, k := range keepalives {
		if _, exists := managed[k.ServerID]; exists {
			continue
		}
		managed[k.ServerID] = &ManagedInfo{
			Kind:        OwnerKeepalive,
			KeepaliveID: k.ID,
			Name:        k.Label,
			Active:      k.Enabled,
		}
	}

	return managed, nil
}

func ConflictOf(serverID int64, kind string, targetID int64, managed map[int64]*ManagedInfo) string {
	owner := managed[serverID]
	if owner == nil {
		return ""
	}
	if owner.Kind == kind && owner.GroupID == targetID {
		return ""
	}
	if lbl, ok := OwnerLabels[owner.Kind]; ok {
		return lbl
	}
	return owner.Kind
}

func (c *Coordinator) EnsureFree(serverIDs []int64, kind string, targetID int64, labels map[int64]string) error {
	managed, err := c.ManagedMap()
	if err != nil {
		return err
	}
	for _, sid := range serverIDs {
		taken := ConflictOf(sid, kind, targetID, managed)
		if taken == "" {
			continue
		}
		name := labels[sid]
		if name == "" {
			name = fmt.Sprintf("#%d", sid)
		}
		return store.Validationf("%s 已加入%s，一台实例只能归一个流程管，先移出后再添加", name, taken)
	}
	return nil
}
