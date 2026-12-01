package fixture

import "fmt"

// SlotLayout 描述一个子块在定长容器中的物理位置。
//
// 空块同样占用槽位（Skipped=true），所以“允许跳过”只影响解码是否读取，
// 不影响后续块的偏移——位置被完整保留并模拟。
type SlotLayout struct {
	Index   int    // 槽位序号（从 0 开始，含空块）
	Offset  int    // 字节级偏移 = Index * SlotSize
	BlockID string // 占据该槽位的块标识
	Domain  Domain
	Empty   bool // 是否为可跳过的空块
	Skipped bool // 解码时是否实际跳过（== Empty 且容器有效）
}

// LayoutReport 是完整的槽位布局与容量判定结果。
type LayoutReport struct {
	SlotSize int          `json:"slotSize"`
	Capacity int          `json:"capacity"`
	Used     int          `json:"usedSlots"`
	Fits     bool         `json:"fits"`
	Slots    []SlotLayout `json:"slots"`
}

// Layout 完全模拟子块的定长槽位位置，并在容量断点处判定是否容纳。
//
// 每个块（含空块）恰好占用一个槽位；Used 超过 Capacity 即越界。
// 容量断点前后的区别只在这里发生：少一个块 Fits=true，多一个 Fits=false。
func Layout(c Container) LayoutReport {
	rep := LayoutReport{SlotSize: c.SlotSize, Capacity: c.Capacity, Fits: true}
	for i, b := range c.Blocks {
		rep.Slots = append(rep.Slots, SlotLayout{
			Index:   i,
			Offset:  i * c.SlotSize,
			BlockID: string(b.ID),
			Domain:  b.Domain,
			Empty:   b.IsEmpty(),
			Skipped: b.IsEmpty(),
		})
	}
	rep.Used = len(c.Blocks)
	rep.Fits = rep.Used <= c.Capacity
	return rep
}

// CheckCapacity 在容量断点处返回越界错误，否则 nil。
func CheckCapacity(c Container) error {
	rep := Layout(c)
	if !rep.Fits {
		return fmt.Errorf("capacity overflow: used %d slots > capacity %d (slotSize=%d)",
			rep.Used, rep.Capacity, rep.SlotSize)
	}
	return nil
}
