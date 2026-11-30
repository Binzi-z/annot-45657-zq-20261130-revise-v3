package fixture

import (
	"bytes"
	"sort"
)

// 确定性错误码：验证器只输出这组封闭枚举，任何合规解码得到相同序列。
const (
	ErrBadMagic          = "BAD_MAGIC"
	ErrBadVersion        = "BAD_VERSION"
	ErrDigestMismatch    = "DIGEST_MISMATCH"
	ErrUnknownDomain     = "UNKNOWN_DOMAIN"
	ErrDuplicateDomain   = "DUPLICATE_DOMAIN"
	ErrPositionOverlap   = "POSITION_OVERLAP"
	ErrPositionSpan      = "POSITION_SPAN"
	ErrCapacityExceeded  = "CAPACITY_EXCEEDED"
	ErrEmptyBlockRefs    = "EMPTY_BLOCK_REFS"
	ErrDictPinUnknown    = "DICT_PIN_UNKNOWN"
	ErrDictGenRegression = "DICT_GEN_REGRESSION"
	ErrCrossDomainReuse  = "CROSS_DOMAIN_REUSE"
	ErrEntryNameUnknown  = "ENTRY_NAME_UNKNOWN"
	ErrBindMismatch      = "BIND_MISMATCH"
)

// Edge 描述一条“块 -> 字典代”的共享边。Legal=false 即题面禁止的跨域共享边，
// 其中受限块引用公开域同名条目的边永远是非法边。
type Edge struct {
	BlockID     string
	FromDomain  string
	ToDomain    string
	DictID      uint32
	Gen         uint32
	EntryName   string
	FromKind    uint8
	ToKind      uint8
	Legal       bool
	IllegalCode string
}

// Finding 是一条确定性诊断。Seq 是全局有序键（块按其在 B 区的 1 基序号定位，
// SubStep 区分同一块内的检查次序），保证每次运行顺序一致。
type Finding struct {
	Seq      float64
	Code     string
	BlockID  string
	DomainID string
	Detail   string
}

// Report 是完整验证报告。
type Report struct {
	Accepted        bool
	HeaderOK        bool
	DigestOK        bool
	Findings        []Finding
	Edges           []Edge
	BlocksSwept     int
	RefsResolved    int
	EmptyBlocks     int
	FirstErrorIndex int // 首个语义 Finding 在 Findings 中的下标；无则 -1
}

type pinKey struct {
	dictID uint32
	gen    uint32
}

func domainKey(kind uint8) string {
	switch kind {
	case DomainPublic:
		return "P"
	case DomainRestricted:
		return "R"
	default:
		return "?"
	}
}

// Validate 以逐记录方式跑完整参考模型，完全模拟子块位置、字典版本、
// 可跳过空块与容量。整个函数无随机数、无 map 迭代驱动的顺序依赖。
func (c *Container) Validate() *Report {
	rep := &Report{Accepted: true, FirstErrorIndex: -1}
	rep.BlocksSwept = len(c.Blocks)

	// --- 容器头与两区一摘要 ---
	if c.Hdr.Magic != MagicOFMC {
		rep.add(Finding{Seq: 0.1, Code: ErrBadMagic, Detail: "魔数不是虚构 OFMC 魔数"})
	}
	if c.Hdr.Version != VersionOFMC {
		rep.add(Finding{Seq: 0.2, Code: ErrBadVersion, Detail: "格式版本不受支持"})
	}
	rep.HeaderOK = len(rep.Findings) == 0

	gotDigest := TwoZoneDigest(EncodeZoneA(c.Domains, c.DictGens), EncodeZoneB(c.Blocks))
	if !bytes.Equal(gotDigest, c.Hdr.Digest) {
		rep.DigestOK = false
		rep.add(Finding{Seq: 0.3, Code: ErrDigestMismatch, Detail: "两区合并摘要与容器头不一致"})
	} else {
		rep.DigestOK = true
	}

	// --- A 区：域表 ---
	domainKind := map[string]uint8{}
	for i, d := range c.Domains {
		if _, dup := domainKind[d.DomainID]; dup {
			rep.add(Finding{Seq: float64(1000 + i), Code: ErrDuplicateDomain, DomainID: d.DomainID,
				Detail: "保护域名重复"})
			continue
		}
		domainKind[d.DomainID] = d.Kind
	}

	// --- A 区：字典代索引（dictID,gen）-> 代 ---
	pins := map[pinKey]DictGen{}
	for _, g := range c.DictGens {
		pins[pinKey{g.DictID, g.Gen}] = g
	}

	// --- B 区：逐块位置模拟（先全量位置检查，确定数据跨度） ---
	// 位置按 (Offset, Length) 闭开区间判定重叠；空块 Length=0 可被安全跳过，
	// 仍保留 Offset/Capacity 作为预留位置。
	type span struct{ off, end uint64 }
	placed := map[string]span{}
	var maxEnd uint64
	for i, blk := range c.Blocks {
		base := float64(i + 1)
		end := blk.Offset + blk.Length
		placed[blk.BlockID] = span{blk.Offset, end}
		if end > maxEnd {
			maxEnd = end
		}
		if blk.Length > blk.Capacity {
			rep.add(Finding{Seq: base + 0.01, Code: ErrCapacityExceeded, BlockID: blk.BlockID,
				DomainID: blk.DomainID, Detail: "长度超过块容量（容量断点）"})
		}
		if blk.Length == 0 && len(blk.Refs) != 0 {
			rep.add(Finding{Seq: base + 0.02, Code: ErrEmptyBlockRefs, BlockID: blk.BlockID,
				DomainID: blk.DomainID, Detail: "可跳过空块不允许携带引用"})
		}
		if blk.Length == 0 {
			rep.EmptyBlocks++
		}
	}
	// 重叠：仅对实际占用（Length>0）的块两两比较，按块序号稳定输出。
	for i := range c.Blocks {
		bi := c.Blocks[i]
		if bi.Length == 0 {
			continue
		}
		si := placed[bi.BlockID]
		for j := 0; j < i; j++ {
			bj := c.Blocks[j]
			if bj.Length == 0 {
				continue
			}
			sj := placed[bj.BlockID]
			if si.off < sj.end && sj.off < si.end {
				rep.add(Finding{Seq: float64(i+1) + 0.03, Code: ErrPositionOverlap, BlockID: bi.BlockID,
					DomainID: bi.DomainID, Detail: "与块 " + bj.BlockID + " 的位置区间重叠"})
			}
		}
	}
	if maxEnd > c.Hdr.DataSpan {
		rep.add(Finding{Seq: 0.4, Code: ErrPositionSpan,
			Detail: "块实际末端超出容器头声明的数据跨度"})
	}

	// --- B 区：逐块字典版本、域隔离、逐引用名字解析与绑定比对 ---
	// 同一字典血缘（按 DictID）上，PinGen 必须不回归；空块可跳过负载，但它
	// 钉住的代仍计入血缘位置，从而模拟“空块之后字典代移动”。
	lastGen := map[uint32]uint32{}
	for i, blk := range c.Blocks {
		base := float64(i + 1)
		blockKind, knownDomain := domainKind[blk.DomainID]
		if !knownDomain {
			rep.add(Finding{Seq: base + 0.10, Code: ErrUnknownDomain, BlockID: blk.BlockID,
				DomainID: blk.DomainID, Detail: "块所属保护域未在 A 区声明"})
			continue
		}

		g, pinned := pins[pinKey{blk.PinDictID, blk.PinGen}]
		if !pinned {
			rep.add(Finding{Seq: base + 0.20, Code: ErrDictPinUnknown, BlockID: blk.BlockID,
				DomainID: blk.DomainID, Detail: "钉住的字典代在 A 区不存在"})
			continue
		}

		if prev, ok := lastGen[blk.PinDictID]; ok && blk.PinGen < prev {
			rep.add(Finding{Seq: base + 0.30, Code: ErrDictGenRegression, BlockID: blk.BlockID,
				DomainID: blk.DomainID, Detail: "同一字典血缘上的代序号发生回退"})
		}
		lastGen[blk.PinDictID] = blk.PinGen

		dictKind, dictDomainKnown := domainKind[g.DomainID]
		if !dictDomainKnown {
			rep.add(Finding{Seq: base + 0.40, Code: ErrUnknownDomain, BlockID: blk.BlockID,
				DomainID: g.DomainID, Detail: "字典代所属保护域未在 A 区声明"})
			continue
		}

		// 条目名 -> 绑定 的局部索引只在该代内有效。
		entryBind := map[string]string{}
		for _, e := range g.Entries {
			entryBind[e.Name] = e.Bind
		}

		for rIdx, r := range blk.Refs {
			rep.RefsResolved++
			legal := blk.DomainID == g.DomainID
			edge := Edge{
				BlockID: blk.BlockID, FromDomain: blk.DomainID, ToDomain: g.DomainID,
				DictID: blk.PinDictID, Gen: blk.PinGen, EntryName: r.EntryName,
				FromKind: blockKind, ToKind: dictKind, Legal: legal,
			}
			if !legal {
				// 题面硬性禁止：受限块引用另一（公开）域的同名条目。
				edge.IllegalCode = ErrCrossDomainReuse
				rep.add(Finding{
					Seq: base + 0.50 + float64(rIdx)*0.001, Code: ErrCrossDomainReuse,
					BlockID: blk.BlockID, DomainID: blk.DomainID,
					Detail: domainKey(blockKind) + "域块经字典" + itoa(blk.PinDictID) +
						"代" + itoa(blk.PinGen) + "引用" + domainKey(dictKind) + "域同名条目 " + r.EntryName,
				})
			}
			rep.Edges = append(rep.Edges, edge)

			bind, ok := entryBind[r.EntryName]
			if !ok {
				rep.add(Finding{Seq: base + 0.60 + float64(rIdx)*0.001, Code: ErrEntryNameUnknown,
					BlockID: blk.BlockID, DomainID: blk.DomainID,
					Detail: "条目名在钉住的字典代中不存在: " + r.EntryName})
				continue
			}
			if bind != r.ExpectBind {
				rep.add(Finding{Seq: base + 0.70 + float64(rIdx)*0.001, Code: ErrBindMismatch,
					BlockID: blk.BlockID, DomainID: blk.DomainID,
					Detail: "同名地址 " + r.EntryName + " 的绑定与期望不一致"})
			}
		}
	}

	// 边按稳定键排序，保证“同一条禁止共享边”在所有解码中位置一致。
	sort.SliceStable(rep.Edges, func(a, b int) bool {
		x, y := rep.Edges[a], rep.Edges[b]
		if x.BlockID != y.BlockID {
			return x.BlockID < y.BlockID
		}
		if x.EntryName != y.EntryName {
			return x.EntryName < y.EntryName
		}
		if x.DictID != y.DictID {
			return x.DictID < y.DictID
		}
		return x.Gen < y.Gen
	})
	// Findings 已按 Seq 追加，这里再做一次确定性归并排序。
	sort.SliceStable(rep.Findings, func(a, b int) bool { return rep.Findings[a].Seq < rep.Findings[b].Seq })
	for i, f := range rep.Findings {
		if f.Code != ErrDigestMismatch && f.Code != ErrBadMagic && f.Code != ErrBadVersion {
			rep.FirstErrorIndex = i
			break
		}
	}
	if len(rep.Findings) != 0 {
		rep.Accepted = false
	}
	return rep
}

func (r *Report) add(f Finding) { r.Findings = append(r.Findings, f) }

// FirstSemanticError 返回首个语义级 Finding（不含纯头/摘要诊断）。
func (r *Report) FirstSemanticError() *Finding {
	if r.FirstErrorIndex < 0 {
		return nil
	}
	f := r.Findings[r.FirstErrorIndex]
	return &f
}

// IllegalEdges 只返回禁止共享边。
func (r *Report) IllegalEdges() []Edge {
	var out []Edge
	for _, e := range r.Edges {
		if !e.Legal {
			out = append(out, e)
		}
	}
	return out
}

// ---- 可重复验证的最小字典前缀 ----

// Truncate 返回只保留 A 区前 flatLimit 条展平记录的容器副本，并重新密封。
// 域记录始终保留；超过前缀的字典代被整条丢弃。B 区原样保留，用于复现
// “块钉住了一个前缀中尚不存在的字典代”这一类错误。
func (c *Container) Truncate(flatLimit int) *Container {
	flat := FlattenDictionary(c)
	if flatLimit > len(flat) {
		flatLimit = len(flat)
	}
	keepGens := map[pinKey]bool{}
	for _, rec := range flat[:flatLimit] {
		if rec.Kind == RecDict {
			keepGens[pinKey{rec.DictID, rec.Gen}] = true
		}
	}
	gens := make([]DictGen, 0, len(c.DictGens))
	for _, g := range c.DictGens {
		if keepGens[pinKey{g.DictID, g.Gen}] {
			gens = append(gens, g)
		}
	}
	blocks := make([]Block, len(c.Blocks))
	for i, b := range c.Blocks {
		blocks[i] = cloneBlock(b)
	}
	out := &Container{
		Domains:  append([]Domain(nil), c.Domains...),
		DictGens: gens,
		Blocks:   blocks,
	}
	out.Seal()
	return out
}

// MinimalDictPrefix 针对目标 Finding（通常是第一处错误重用），从最小长度
// 开始线性探测，返回能在独立重放中再次产生同一错误码的最小展平字典前缀
// 长度，以及该前缀的可读记录清单。
func (c *Container) MinimalDictPrefix(target Finding) (int, []FlatDictRecord, *Report) {
	flat := FlattenDictionary(c)
	blocks := make([]Block, len(c.Blocks))
	for i, b := range c.Blocks {
		blocks[i] = cloneBlock(b)
	}
	for k := 1; k <= len(flat); k++ {
		rep := c.Truncate(k)
		rr := rep.Validate()
		for _, f := range rr.Findings {
			if f.Code == target.Code && f.BlockID == target.BlockID {
				return k, flat[:k], rr
			}
		}
	}
	return len(flat), flat, c.Validate()
}

func cloneBlock(b Block) Block {
	cp := b
	cp.Refs = append([]Ref(nil), b.Refs...)
	return cp
}

// itoa 避免在热路径引入 strconv 的轻量整数格式化。
func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
