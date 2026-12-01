package fixture

import "fmt"

// Demo 是一个带说明的演示场景。
type Demo struct {
	Title     string    `json:"title"`
	Explain   string    `json:"explain"`
	Container Container `json:"container"`
}

// DemoSet 返回覆盖全部要求场景的确定性演示集合（标识全部虚构）。
func DemoSet() []Demo {
	return []Demo{
		demoGenShiftAfterEmpty(),
		demoTwoZonesOneDigest(),
		demoSameNameDifferentBinding(),
		demoCapacityBreakpoint(false),
		demoCapacityBreakpoint(true),
	}
}

// demoGenShiftAfterEmpty：空块推动受限域字典代，后续块若仍用旧代即被判 stale。
func demoGenShiftAfterEmpty() Demo {
	c := Container{
		Name: "faux-genshift", SlotSize: 64, Capacity: 8,
		Entries: []DictEntry{
			{Name: "faux-a", Gen: 1, Owner: DomainRestricted, Digest: "d1"},
			{Name: "faux-a", Gen: 2, Owner: DomainRestricted, Digest: "d2"},
		},
		Blocks: []Block{
			{ID: "faux-r1", Domain: DomainRestricted, Gen: 1, Refs: []string{"faux-a"}},
			{ID: "faux-empty-r", Domain: DomainRestricted, GenAdvance: 1}, // 跳过，代 1→2
			{ID: "faux-r2-stale", Domain: DomainRestricted, Gen: 1, Refs: []string{"faux-a"}},
		},
	}
	return Demo{
		Title:     "空块后字典代移动",
		Explain:   "空块固定占槽并把受限域代从 1 推到 2；faux-r2-stale 仍声明 gen=1，触发 stale-generation，其引用在 gen1 仍可解析但代已漂移。",
		Container: c,
	}
}

// demoTwoZonesOneDigest：两个域各有摘要完全相同的条目，但绑定不同，必须是两条边。
func demoTwoZonesOneDigest() Demo {
	c := Container{
		Name: "faux-shared-digest", SlotSize: 64, Capacity: 8,
		Entries: []DictEntry{
			{Name: "faux-k", Gen: 1, Owner: DomainPublic, Digest: "SAME-DIGEST"},
			{Name: "faux-k", Gen: 1, Owner: DomainRestricted, Digest: "SAME-DIGEST"},
		},
		Blocks: []Block{
			{ID: "faux-pub", Domain: DomainPublic, Gen: 1, Refs: []string{"faux-k"}},
			{ID: "faux-res", Domain: DomainRestricted, Gen: 1, Refs: []string{"faux-k"}},
		},
	}
	return Demo{
		Title:     "两个区一个摘要",
		Explain:   "同名且同摘要 SAME-DIGEST，但 Owner 不同 → 绑定键不同，恢复为两条独立边，禁止按摘要合并。",
		Container: c,
	}
}

// demoSameNameDifferentBinding：受限块引用的名字只在公开域有绑定 → forbidden-share。
func demoSameNameDifferentBinding() Demo {
	c := Container{
		Name: "faux-forbidden-share", SlotSize: 64, Capacity: 8,
		Entries: []DictEntry{
			{Name: "faux-x", Gen: 1, Owner: DomainPublic, Digest: "pub-only"},
			{Name: "faux-own", Gen: 1, Owner: DomainRestricted, Digest: "res-own"},
		},
		Blocks: []Block{
			{ID: "faux-pub1", Domain: DomainPublic, Gen: 1, Refs: []string{"faux-x"}},
			{ID: "faux-res-bad", Domain: DomainRestricted, Gen: 1, Refs: []string{"faux-x"}},
			{ID: "faux-res-ok", Domain: DomainRestricted, Gen: 1, Refs: []string{"faux-own"}},
		},
	}
	return Demo{
		Title:     "同名地址但绑定不相同（禁止共享的边）",
		Explain:   "faux-res-bad 在受限域 gen1 找不到 faux-x，而公开域存在同名条目 → 第一处 forbidden-share；合规解码器必须一致恢复这条边而非回退解析。",
		Container: c,
	}
}

// demoCapacityBreakpoint：同一布局在容量断点前后分别 Fits / 越界。
func demoCapacityBreakpoint(overflow bool) Demo {
	cap := 3
	title := "容量断点之前（恰好容纳）"
	if overflow {
		cap = 2
		title = "容量断点之后（越界拒绝）"
	}
	c := Container{
		Name: fmt.Sprintf("faux-cap-%d", cap), SlotSize: 32, Capacity: cap,
		Entries: []DictEntry{{Name: "faux-c", Gen: 1, Owner: DomainPublic, Digest: "dc"}},
		Blocks: []Block{
			{ID: "faux-b0", Domain: DomainPublic, Gen: 1, Refs: []string{"faux-c"}},
			{ID: "faux-b1", Domain: DomainPublic, GenAdvance: 1},
			{ID: "faux-b2", Domain: DomainPublic, Gen: 2},
		},
	}
	return Demo{Title: title, Explain: "三个块各占一个定长槽位（含空块）；容量 3 容纳，容量 2 在断点处拒绝。", Container: c}
}
