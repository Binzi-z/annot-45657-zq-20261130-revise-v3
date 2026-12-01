package fixture

import "fmt"

// LongSample 是一个确定性的长容器：所有标识均为虚构（faux- 前缀），
// 两个保护域、多代字典、穿插的可跳过空块。
type LongSample struct {
	Container    Container
	TargetEntry  DictEntry // 被局部替换的字典项
	DependentIDs []string  // 实际引用该绑定的块标识（重查对象）
}

// BuildLongSample 构造 n 个非空数据块（外加每域若干空块）的长样本。
//
// 布局是完全确定的：按槽位交替放入公开/受限块，每个域在固定位置插入
// 空块以推动字典代。每个数据块引用“本域、当前代”下唯一存在的虚构名，
// 因此默认整体合规。
func BuildLongSample(n, slotSize, capacity int) LongSample {
	c := Container{Name: "faux-long-container", SlotSize: slotSize, Capacity: capacity}
	gen := map[Domain]int{DomainPublic: 1, DomainRestricted: 1}
	entrySeen := map[string]bool{}
	addEntry := func(d Domain, g int, name string) {
		e := DictEntry{Name: name, Gen: g, Owner: d, Digest: "faux-dgst-" + name}
		if entrySeen[e.Key()] {
			return
		}
		entrySeen[e.Key()] = true
		c.Entries = append(c.Entries, e)
	}

	var target DictEntry
	var dependents []string
	domainDataCount := map[Domain]int{}
	for i := 0; i < n; i++ {
		d := DomainPublic
		if i%2 == 1 {
			d = DomainRestricted
		}
		// 每个域每放 4 个自己的数据块，先插一个本域空块推动字典代。
		// 空块按域独立计数，保证两个域都会发生代移动。
		if domainDataCount[d] > 0 && domainDataCount[d]%4 == 0 {
			adv := 1
			c.Blocks = append(c.Blocks, Block{
				ID: Domain(fmt.Sprintf("faux-empty-%s-%d", d, i)), Domain: d, GenAdvance: adv,
			})
			gen[d] += adv
		}
		domainDataCount[d]++

		g := gen[d]
		name := fmt.Sprintf("faux-name-%s-g%d", d, g)
		blockID := fmt.Sprintf("faux-blk-%03d-%s", i, d)
		c.Blocks = append(c.Blocks, Block{
			ID: Domain(blockID), Domain: d, Gen: g, Refs: []string{name},
			Digest: "faux-block-dgst-" + blockID,
		})
		addEntry(d, g, name)

		// 选定受限域第 2 代条目作为局部替换目标，记录其真实依赖块。
		if d == DomainRestricted && g == 2 && target.Name == "" {
			target = DictEntry{Name: name, Gen: g, Owner: d, Digest: "faux-dgst-" + name}
		}
		if d == target.Owner && g == target.Gen && name == target.Name && target.Name != "" {
			dependents = append(dependents, blockID)
		}
	}
	return LongSample{Container: c, TargetEntry: target, DependentIDs: dependents}
}

// RevalidationStats 比较“全量重查”和“局部重查”。
type RevalidationStats struct {
	TotalBlocks        int `json:"totalBlocks"`        // 容器内总块数（含空块）
	FullRecheckBlocks  int `json:"fullRecheckBlocks"`  // 全量重解码触及的非空块数
	LocalRecheckBlocks int `json:"localRecheckBlocks"` // 仅重查受影响绑定所需的块数
	SkippedEmptySlots  int `json:"skippedEmptySlots"`  // 被允许跳过的空块槽位数
}

// ReplaceEntryDigest 局部替换一个字典项的摘要（模拟字典项就地更新），
// 返回替换后的容器副本。绑定键 (域,代,名) 不变，只改摘要，因此只有
// 真正解析到该绑定的边需要重查。
func ReplaceEntryDigest(c Container, target DictEntry, newDigest string) Container {
	out := c
	out.Entries = append([]DictEntry(nil), c.Entries...)
	for i := range out.Entries {
		if out.Entries[i].Key() == target.Key() {
			out.Entries[i].Digest = newDigest
		}
	}
	return out
}

// MeasureRevalidation 在长样本上统计局部替换后“实际需要重查的块数”。
//
// 全量重查 = 重新解码并解析所有非空块的所有引用；
// 局部重查 = 仅重跑边 BindingKey 命中目标绑定的块。
// 两者对目标边得到的新摘要必须一致，证明局部重查充分且结果等价。
func MeasureRevalidation(s LongSample, newDigest string) (RevalidationStats, bool) {
	var st RevalidationStats
	base := Decode(s.Container)
	st.TotalBlocks = len(s.Container.Blocks)

	// 全量重查。
	full := Decode(ReplaceEntryDigest(s.Container, s.TargetEntry, newDigest))
	for _, tr := range full.Traces {
		if !tr.Empty {
			st.FullRecheckBlocks++
		} else {
			st.SkippedEmptySlots++
		}
	}

	// 局部重查：从基线边集合里筛出命中目标绑定的块（去重）。
	hits := map[string]bool{}
	for _, e := range base.Edges {
		if e.BindingKey == s.TargetEntry.Key() {
			hits[e.BlockID] = true
		}
	}
	st.LocalRecheckBlocks = len(hits)

	// 等价性核对：局部命中的块在全量重解码里确实拿到了新摘要。
	gotNew := map[string]bool{}
	for _, e := range full.Edges {
		if e.BindingKey == s.TargetEntry.Key() && e.Digest == newDigest {
			gotNew[e.BlockID] = true
		}
	}
	equivalent := len(gotNew) == len(hits)
	for id := range hits {
		if !gotNew[id] {
			equivalent = false
		}
	}
	return st, equivalent
}
