package fixture

import "testing"

// 场景 1：空块后字典代移动。空块跳过但推动本域代，旧代块被判 stale，
// 且后续块的位置偏移仍按“含空块”的槽位计算。
func TestGenShiftAfterEmpty(t *testing.T) {
	c := Container{
		Name: "t-genshift", SlotSize: 10, Capacity: 8,
		Entries: []DictEntry{
			{Name: "a", Gen: 1, Owner: DomainRestricted, Digest: "d1"},
			{Name: "a", Gen: 2, Owner: DomainRestricted, Digest: "d2"},
		},
		Blocks: []Block{
			{ID: "r1", Domain: DomainRestricted, Gen: 1, Refs: []string{"a"}},
			{ID: "empty", Domain: DomainRestricted, GenAdvance: 1},
			{ID: "r2", Domain: DomainRestricted, Gen: 1, Refs: []string{"a"}},
			{ID: "r3", Domain: DomainRestricted, Gen: 2, Refs: []string{"a"}},
		},
	}
	rep := Decode(c)

	// 位置：空块占槽，r3 在槽位 3、偏移 30。
	if rep.Layout.Slots[1].Skipped != true || rep.Layout.Slots[3].Offset != 30 {
		t.Fatalf("empty block must keep a slot and shift offsets: %+v", rep.Layout.Slots)
	}
	// 代：受限域最终代必须是 2。
	if rep.FinalGen[DomainRestricted] != 2 {
		t.Fatalf("final restricted gen = %d, want 2", rep.FinalGen[DomainRestricted])
	}
	// 违规：只有 r2 一条 stale-generation。
	if len(rep.Violations) != 1 || rep.Violations[0].Code != ViolationStaleGeneration ||
		rep.Violations[0].Slot != 2 {
		t.Fatalf("want one stale-generation at slot 2, got %+v", rep.Violations)
	}
	// 代移动后 r3 用 gen2 正常解析，边绑定到 g2 而非 g1。
	var g2 bool
	for _, e := range rep.Edges {
		if e.BlockID == "r3" && e.BindingKey == "restricted/a@g2" {
			g2 = true
		}
	}
	if !g2 {
		t.Fatal("r3 must resolve against generation 2 after the empty block")
	}
}

// 场景 2：两个区一个摘要。同名同摘要但域不同 → 两条独立边，绝不合并。
func TestTwoZonesOneDigest(t *testing.T) {
	c := Container{
		Name: "t-digest", SlotSize: 4, Capacity: 4,
		Entries: []DictEntry{
			{Name: "k", Gen: 1, Owner: DomainPublic, Digest: "SAME"},
			{Name: "k", Gen: 1, Owner: DomainRestricted, Digest: "SAME"},
		},
		Blocks: []Block{
			{ID: "pb", Domain: DomainPublic, Gen: 1, Refs: []string{"k"}},
			{ID: "rb", Domain: DomainRestricted, Gen: 1, Refs: []string{"k"}},
		},
	}
	rep := Decode(c)
	if !rep.OK {
		t.Fatalf("same digest across zones must be legal, got %+v", rep.Violations)
	}
	if len(rep.Edges) != 2 {
		t.Fatalf("want 2 distinct edges, got %d", len(rep.Edges))
	}
	keys := map[string]bool{}
	for _, e := range rep.Edges {
		keys[e.BindingKey] = true
	}
	if !keys["public/k@g1"] || !keys["restricted/k@g1"] {
		t.Fatalf("both bindings must be present, got %v", keys)
	}
}

// 场景 3：同名地址但绑定不相同 —— 受限块命中禁止共享边。
func TestSameNameForbiddenShare(t *testing.T) {
	c := Container{
		Name: "t-forbidden", SlotSize: 4, Capacity: 4,
		Entries: []DictEntry{
			{Name: "x", Gen: 1, Owner: DomainPublic, Digest: "pub"},
			{Name: "own", Gen: 1, Owner: DomainRestricted, Digest: "res"},
		},
		Blocks: []Block{
			{ID: "good-pub", Domain: DomainPublic, Gen: 1, Refs: []string{"x"}},
			{ID: "bad-res", Domain: DomainRestricted, Gen: 1, Refs: []string{"x"}},
			{ID: "good-res", Domain: DomainRestricted, Gen: 1, Refs: []string{"own"}},
		},
	}
	rep := Decode(c)
	first := rep.FirstViolation()
	if first == nil || first.Code != ViolationForbiddenShare {
		t.Fatalf("want forbidden-share as first violation, got %+v", rep.Violations)
	}
	if first.Slot != 1 || first.BlockID != "bad-res" || first.RefName != "x" {
		t.Fatalf("wrong first-violation location: %+v", first)
	}
	if first.PublicEntryKey != "public/x@g1" {
		t.Fatalf("must name the mis-referenced public entry, got %q", first.PublicEntryKey)
	}
	// 同域内共享合法：good-res 的 own 仍应解析成功。
	if len(rep.Edges) != 2 {
		t.Fatalf("intra-domain share must still resolve, edges=%d", len(rep.Edges))
	}
}

// 场景 4a/4b：容量断点前后。同一布局，容量 3 容纳、容量 2 越界。
func TestCapacityBreakpoint(t *testing.T) {
	mk := func(cap int) Container {
		return Container{
			Name: "t-cap", SlotSize: 8, Capacity: cap,
			Entries: []DictEntry{{Name: "c", Gen: 1, Owner: DomainPublic, Digest: "dc"}},
			Blocks: []Block{
				{ID: "b0", Domain: DomainPublic, Gen: 1, Refs: []string{"c"}},
				{ID: "b1", Domain: DomainPublic, GenAdvance: 1},
				{ID: "b2", Domain: DomainPublic, Gen: 2},
			},
		}
	}
	if err := CheckCapacity(mk(3)); err != nil {
		t.Fatalf("capacity 3 must fit 3 slots: %v", err)
	}
	before := Decode(mk(3))
	if !before.OK {
		t.Fatalf("at/under breakpoint must be compliant: %+v", before.Violations)
	}
	after := Decode(mk(2))
	if after.OK || after.Violations[0].Code != ViolationCapacityOverflow {
		t.Fatalf("over breakpoint must report capacity-overflow, got %+v", after.Violations)
	}
}

// 最小前缀：找到的前缀必须可重复复现同一首错，且严格最小（再短一个就不复现）。
func TestMinimalPrefixReproducibleAndMinimal(t *testing.T) {
	c := Container{
		Name: "t-prefix", SlotSize: 4, Capacity: 8,
		Entries: []DictEntry{
			{Name: "z", Gen: 1, Owner: DomainRestricted, Digest: "z"},
			{Name: "y", Gen: 1, Owner: DomainRestricted, Digest: "y"},
			{Name: "x", Gen: 1, Owner: DomainPublic, Digest: "pub"},
		},
		Blocks: []Block{
			{ID: "rb", Domain: DomainRestricted, Gen: 1, Refs: []string{"x"}},
		},
	}
	mp, err := MinimalPrefixForFirstViolation(c)
	if err != nil {
		t.Fatal(err)
	}
	if !mp.RecheckOK || mp.Target.Code != ViolationForbiddenShare {
		t.Fatalf("prefix must reproduce forbidden-share, got %+v", mp)
	}
	dict, _ := BuildDictionary(c.Entries)
	// 严格最小性：长度 n-1 的前缀不应再复现同一首错。
	if mp.Length > 0 {
		smaller := c
		smaller.Entries = dict.Prefix(mp.Length - 1)
		sub := Decode(smaller)
		v := sub.FirstViolation()
		if v != nil && v.Code == mp.Target.Code && v.Slot == mp.Target.Slot && v.RefName == mp.Target.RefName {
			t.Fatalf("prefix of length %d is not minimal", mp.Length-1)
		}
	}
}

// 合规容器没有首错，最小前缀返回 ErrNoViolation。
func TestMinimalPrefixOnCompliant(t *testing.T) {
	c := Container{
		Name: "t-ok", SlotSize: 4, Capacity: 4,
		Entries: []DictEntry{{Name: "k", Gen: 1, Owner: DomainPublic, Digest: "d"}},
		Blocks:  []Block{{ID: "pb", Domain: DomainPublic, Gen: 1, Refs: []string{"k"}}},
	}
	if _, err := MinimalPrefixForFirstViolation(c); err != ErrNoViolation {
		t.Fatalf("want ErrNoViolation, got %v", err)
	}
}

// 指纹确定性：同一容器两次解码指纹一致；改动一个绑定后指纹必须改变。
func TestFingerprintDeterminism(t *testing.T) {
	c := Container{
		Name: "t-fp", SlotSize: 4, Capacity: 4,
		Entries: []DictEntry{
			{Name: "k", Gen: 1, Owner: DomainPublic, Digest: "SAME"},
			{Name: "k", Gen: 1, Owner: DomainRestricted, Digest: "SAME"},
		},
		Blocks: []Block{
			{ID: "pb", Domain: DomainPublic, Gen: 1, Refs: []string{"k"}},
			{ID: "rb", Domain: DomainRestricted, Gen: 1, Refs: []string{"k"}},
		},
	}
	fp1 := ComputeFingerprint(Decode(c)).SHA256
	fp2 := ComputeFingerprint(Decode(c)).SHA256
	if fp1 != fp2 {
		t.Fatal("fingerprint not deterministic")
	}
	// 把受限域条目改成不同摘要（绑定不同），指纹必须变化。
	c2 := c
	c2.Entries = append([]DictEntry(nil), c.Entries...)
	c2.Entries[1].Digest = "DIFFERENT"
	if ComputeFingerprint(Decode(c2)).SHA256 == fp1 {
		t.Fatal("changed binding must change the fingerprint")
	}
}

// 长样本：局部替换一个字典项后，实际只需重查命中该绑定的块，
// 且局部重查与全量重解码对目标边得到等价结果。
func TestLongSampleLocalRecheck(t *testing.T) {
	s := BuildLongSample(24, 16, 64)
	base := Decode(s.Container)
	if !base.OK {
		t.Fatalf("baseline long sample must be compliant: %+v", base.Violations)
	}
	if s.TargetEntry.Name == "" || len(s.DependentIDs) == 0 {
		t.Fatal("test target/dependents not constructed")
	}
	stats, equiv := MeasureRevalidation(s, "faux-replaced")
	if !equiv {
		t.Fatal("local recheck must be equivalent to full re-decode")
	}
	if stats.LocalRecheckBlocks != len(s.DependentIDs) {
		t.Fatalf("local recheck %d != dependents %d", stats.LocalRecheckBlocks, len(s.DependentIDs))
	}
	if stats.LocalRecheckBlocks >= stats.FullRecheckBlocks {
		t.Fatalf("local recheck (%d) must touch fewer blocks than full (%d)",
			stats.LocalRecheckBlocks, stats.FullRecheckBlocks)
	}
	if stats.SkippedEmptySlots == 0 {
		t.Fatal("long sample must contain skipped empty blocks")
	}
}

// 更大的长样本：局部重查块数应随容器变大而保持远小于全量，证明可扩展性。
func TestLongSampleScaling(t *testing.T) {
	for _, n := range []int{16, 48, 96} {
		s := BuildLongSample(n, 8, n*2)
		stats, equiv := MeasureRevalidation(s, "dig")
		if !equiv {
			t.Fatalf("n=%d not equivalent", n)
		}
		if stats.LocalRecheckBlocks >= stats.FullRecheckBlocks {
			t.Fatalf("n=%d local=%d full=%d", n, stats.LocalRecheckBlocks, stats.FullRecheckBlocks)
		}
	}
}

// 发布 fixture 的两案：reference 合规，boundary 命中 forbidden-share，
// 且 boundary 的最小字典前缀能重复验证。
func TestPublishedFixtureCases(t *testing.T) {
	ref := FixtureInput{
		Blocks:   [][]any{{"p", 1.0, "x"}, {"q", 1.0, "x"}},
		DictFrom: []string{"p", "q"},
	}
	boundary := FixtureInput{
		Blocks:   [][]any{{"p", 1.0, "x"}, {"q", 1.0, "x"}},
		DictFrom: []string{"p", "p"},
	}

	cRef, err := FromFixture("ref", ref, 64, 4)
	if err != nil {
		t.Fatal(err)
	}
	if rep := Decode(cRef); !rep.OK || len(rep.Edges) != 2 {
		t.Fatalf("reference must be compliant with 2 edges: %+v", rep.Violations)
	}

	cB, err := FromFixture("boundary", boundary, 64, 4)
	if err != nil {
		t.Fatal(err)
	}
	repB := Decode(cB)
	first := repB.FirstViolation()
	if first == nil || first.Code != ViolationForbiddenShare || first.BlockID != "q" {
		t.Fatalf("boundary must flag q with forbidden-share, got %+v", repB.Violations)
	}
	mp, err := MinimalPrefixForFirstViolation(cB)
	if err != nil || !mp.RecheckOK {
		t.Fatalf("boundary minimal prefix must re-verify: %v %+v", err, mp)
	}
}

// 字典内同一 (域,代,名) 出现两个绑定时必须报 dictionary-conflict，且不崩溃。
func TestDictionaryConflictRejected(t *testing.T) {
	c := Container{
		Name: "t-conflict", SlotSize: 4, Capacity: 4,
		Entries: []DictEntry{
			{Name: "k", Gen: 1, Owner: DomainPublic, Digest: "a"},
			{Name: "k", Gen: 1, Owner: DomainPublic, Digest: "b"},
		},
		Blocks: []Block{{ID: "pb", Domain: DomainPublic, Gen: 1, Refs: []string{"k"}}},
	}
	rep := Decode(c)
	found := false
	for _, v := range rep.Violations {
		if v.Code == ViolationDictionaryConflict {
			found = true
		}
	}
	if !found {
		t.Fatalf("duplicate binding must be rejected: %+v", rep.Violations)
	}
}
