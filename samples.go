package fixture

// 本文件的所有标识均为虚构：域 alpha-pub / zeta-restr、字典 10/20、
// 块 BLK-5xx/BLK-Lxx、条目名 k-* 均不对应任何真实系统。

// 虚构字典 ID 与域名。
const (
	DomainPub = "alpha-pub"
	DomainRst = "zeta-restr"

	DictPub = uint32(10)
	DictRst = uint32(20)
)

func ent(domain string, dictID, gen uint32, name string) DictEntry {
	return DictEntry{Name: name, Bind: fakeBind(domain, dictID, gen, name)}
}

func ref(domain string, dictID, gen uint32, name string) Ref {
	return Ref{EntryName: name, ExpectBind: fakeBind(domain, dictID, gen, name)}
}

// BuildSmallReference 构造逐记录小参考模型，覆盖题面要求的四类边界：
//   - 空块之后字典代移动（BLK-502 为空且可跳过，BLK-503 钉到更新的代）；
//   - 两个区、一个摘要（容器头只保存一个合并 SHA-256）；
//   - 同名地址但绑定不相同（k-x 在公开/受限两个域各有独立绑定）；
//   - 容量断点前后（BLK-506 恰好满载，BLK-507 超出 1 字节）；
//   - 第一处错误重用：BLK-505 受限块引用公开域字典的同名 k-x。
func BuildSmallReference() *Container {
	domains := []Domain{
		{DomainID: DomainPub, Kind: DomainPublic, ZoneOrd: 1, BindingURI: "fictional://tenant/alpha-pub"},
		{DomainID: DomainRst, Kind: DomainRestricted, ZoneOrd: 2, BindingURI: "fictional://tenant/zeta-restr"},
	}
	gens := []DictGen{
		{DomainID: DomainPub, DictID: DictPub, Gen: 1, SourceZone: DomainPublic, RecordOrd: 1,
			Entries: []DictEntry{ent(DomainPub, DictPub, 1, "k-x"), ent(DomainPub, DictPub, 1, "k-a")}},
		{DomainID: DomainRst, DictID: DictRst, Gen: 1, SourceZone: DomainRestricted, RecordOrd: 2,
			Entries: []DictEntry{ent(DomainRst, DictRst, 1, "k-x"), ent(DomainRst, DictRst, 1, "k-z")}},
		{DomainID: DomainRst, DictID: DictRst, Gen: 2, SourceZone: DomainRestricted, RecordOrd: 3,
			Entries: []DictEntry{ent(DomainRst, DictRst, 2, "k-x"), ent(DomainRst, DictRst, 2, "k-z")}},
		{DomainID: DomainPub, DictID: DictPub, Gen: 2, SourceZone: DomainPublic, RecordOrd: 4,
			Entries: []DictEntry{ent(DomainPub, DictPub, 2, "k-x"), ent(DomainPub, DictPub, 2, "k-b")}},
	}
	blocks := []Block{
		{BlockID: "BLK-501", Offset: 0, Length: 64, Capacity: 64, DomainID: DomainPub,
			PinDictID: DictPub, PinGen: 1, Refs: []Ref{ref(DomainPub, DictPub, 1, "k-a")}},
		// 可跳过空块：不占负载，仍钉住受限字典代 1，占住预留位置。
		{BlockID: "BLK-502", Offset: 64, Length: 0, Capacity: 32, DomainID: DomainRst,
			PinDictID: DictRst, PinGen: 1},
		// 空块之后字典代移动：同血缘钉到代 2（位置越过空块继续）。
		{BlockID: "BLK-503", Offset: 96, Length: 48, Capacity: 48, DomainID: DomainRst,
			PinDictID: DictRst, PinGen: 2, Refs: []Ref{ref(DomainRst, DictRst, 2, "k-z")}},
		{BlockID: "BLK-504", Offset: 144, Length: 16, Capacity: 24, DomainID: DomainRst,
			PinDictID: DictRst, PinGen: 2, Refs: []Ref{ref(DomainRst, DictRst, 2, "k-x")}},
		// 第一处错误重用：受限块钉公开域字典代 2，引用同名 k-x -> 禁止共享边。
		{BlockID: "BLK-505", Offset: 160, Length: 20, Capacity: 32, DomainID: DomainRst,
			PinDictID: DictPub, PinGen: 2, Refs: []Ref{ref(DomainPub, DictPub, 2, "k-x")}},
		// 容量断点前：恰好满载，合规。
		{BlockID: "BLK-506", Offset: 192, Length: 40, Capacity: 40, DomainID: DomainPub,
			PinDictID: DictPub, PinGen: 2, Refs: []Ref{ref(DomainPub, DictPub, 2, "k-b")}},
		// 容量断点后：超出 1 字节。
		{BlockID: "BLK-507", Offset: 232, Length: 41, Capacity: 40, DomainID: DomainPub,
			PinDictID: DictPub, PinGen: 2, Refs: []Ref{ref(DomainPub, DictPub, 2, "k-x")}},
	}
	c := &Container{Domains: domains, DictGens: gens, Blocks: blocks}
	c.Seal()
	return c
}

// BuildGenRegressionVariant 在小模型基础上制造同血缘字典代回退，用于验证
// “空块也计入字典代位置”的代回归检测。
func BuildGenRegressionVariant() *Container {
	c := BuildSmallReference()
	// 把 BLK-503 之后的 BLK-504 从代 2 拉回代 1（同 DictID 血缘回退）。
	for i := range c.Blocks {
		if c.Blocks[i].BlockID == "BLK-504" {
			c.Blocks[i].PinGen = 1
			c.Blocks[i].Refs = []Ref{ref(DomainRst, DictRst, 1, "k-z")}
		}
	}
	c.Seal()
	return c
}

// BuildDigestTamper 在不重新密封的情况下翻转 B 区一个期望绑定，制造
// “两区一摘要”失配，验证摘要能独立抓住内容篡改。
func BuildDigestTamper() *Container {
	c := BuildSmallReference()
	c.Blocks[0].Refs[0].ExpectBind = "deadbeef" // 故意改字节且不 Seal
	return c
}

// ---- 已发布 fixture.json 的最小抽象输入适配 ----
//
// 输入语义：blocks[i] = [块域, 容量, 条目名]；dictFrom[i] 是第 i 个块钉住的
// 字典来源域。reference 案两域各自引用本域字典（合规）；boundary 案第二个块
// 属于 q 域却钉住 p 域字典（跨域重用，非法）。

type fixtureInput struct {
	Blocks   [][]any  `json:"blocks"`
	DictFrom []string `json:"dictFrom"`
}

// BuildFromFixture 把已发布的虚构最小输入提升为 OFMC 容器。
func BuildFromFixture(in fixtureInput) *Container {
	domains := []Domain{
		{DomainID: "p", Kind: DomainPublic, ZoneOrd: 1, BindingURI: "fictional://tenant/p"},
		{DomainID: "q", Kind: DomainRestricted, ZoneOrd: 2, BindingURI: "fictional://tenant/q"},
	}
	dictID := map[string]uint32{"p": 31, "q": 32}
	gens := []DictGen{
		{DomainID: "p", DictID: 31, Gen: 1, SourceZone: DomainPublic, RecordOrd: 1,
			Entries: []DictEntry{ent("p", 31, 1, "x")}},
		{DomainID: "q", DictID: 32, Gen: 1, SourceZone: DomainRestricted, RecordOrd: 2,
			Entries: []DictEntry{ent("q", 32, 1, "x")}},
	}
	blocks := make([]Block, 0, len(in.Blocks))
	for i, triple := range in.Blocks {
		blockDomain, _ := triple[0].(string)
		capV, _ := triple[1].(float64)
		name, _ := triple[2].(string)
		dictDomain := in.DictFrom[i]
		off := uint64(i) * 16
		// 输入数字是负载权重：定长记录占用 1 个权重单位，容量取该值，
		// 因而 Length<=Capacity（满载且非空），偏移间隔 16 保证区间不重叠。
		weight := uint64(capV)
		blocks = append(blocks, Block{
			BlockID: "FBLK-" + itoa(uint32(i+1)), Offset: off, Length: weight,
			Capacity: weight, DomainID: blockDomain,
			PinDictID: dictID[dictDomain], PinGen: 1,
			Refs: []Ref{ref(dictDomain, dictID[dictDomain], 1, name)},
		})
	}
	c := &Container{Domains: domains, DictGens: gens, Blocks: blocks}
	c.Seal()
	return c
}

// ---- 长样本：120 个块、局部替换一个字典项并统计实际重查块数 ----

const longBlocks = 120

// BuildLongSample 生成 120 块的确定性长样本（无随机数），其中含可跳过空块。
func BuildLongSample() *Container {
	domains := []Domain{
		{DomainID: DomainPub, Kind: DomainPublic, ZoneOrd: 1, BindingURI: "fictional://tenant/alpha-pub"},
		{DomainID: DomainRst, Kind: DomainRestricted, ZoneOrd: 2, BindingURI: "fictional://tenant/zeta-restr"},
	}
	gens := make([]DictGen, 0, 20)
	for g := 1; g <= 10; g++ {
		gens = append(gens, DictGen{
			DomainID: DomainPub, DictID: DictPub, Gen: uint32(g), SourceZone: DomainPublic,
			RecordOrd: uint32(g),
			Entries:   []DictEntry{ent(DomainPub, DictPub, uint32(g), "k-x"), ent(DomainPub, DictPub, uint32(g), "k-a")},
		})
	}
	for g := 1; g <= 10; g++ {
		gens = append(gens, DictGen{
			DomainID: DomainRst, DictID: DictRst, Gen: uint32(g), SourceZone: DomainRestricted,
			RecordOrd: uint32(10 + g),
			Entries:   []DictEntry{ent(DomainRst, DictRst, uint32(g), "k-x"), ent(DomainRst, DictRst, uint32(g), "k-z")},
		})
	}

	blocks := make([]Block, 0, longBlocks)
	for i := 0; i < longBlocks; i++ {
		restricted := i%2 == 1
		domain := DomainPub
		dictID := DictPub
		// 同血缘代序号随块单调不下降：每个域各 10 代，由索引相位决定。
		gen := uint32(i/12 + 1)
		if gen > 10 {
			gen = 10
		}
		name := "k-a"
		if restricted {
			domain = DomainRst
			dictID = DictRst
			name = "k-z"
		}
		// 每 15 块放一个可跳过空块（空块无引用，仍钉住当前代）。
		isEmpty := i%15 == 14
		length := uint64(12)
		if isEmpty {
			length = 0
		}
		blk := Block{
			BlockID: "BLK-L" + pad3(uint32(i+1)), Offset: uint64(i) * 16, Length: length,
			Capacity: 16, DomainID: domain, PinDictID: dictID, PinGen: gen,
		}
		if !isEmpty {
			blk.Refs = []Ref{ref(domain, dictID, gen, name)}
		}
		blocks = append(blocks, blk)
	}
	c := &Container{Domains: domains, DictGens: gens, Blocks: blocks}
	c.Seal()
	return c
}

// MutationResult 汇总局部替换实验。
type MutationResult struct {
	BeforeAccepted bool
	AfterAccepted  bool
	// BlocksNeedingRecheck 是元数据层真正需要重新解析该条目的块集合，
	// 按参考模型逐块推导（只有钉住受影响代、且确实引用该条目的块）。
	BlocksNeedingRecheck []string
	// RecheckCount 即“实际重查的块数”。
	RecheckCount int
	AfterReport  *Report
}

// MutateEntry 把指定域/字典/代中的一个条目绑定替换为新虚构绑定，重新密封，
// 然后重跑验证并统计受影响块。
func MutateEntry(base *Container, domain string, dictID, gen uint32, entryName string) *Container {
	c := cloneContainer(base)
	for gi := range c.DictGens {
		g := &c.DictGens[gi]
		if g.DomainID == domain && g.DictID == dictID && g.Gen == gen {
			for ei := range g.Entries {
				if g.Entries[ei].Name == entryName {
					g.Entries[ei].Bind = fakeBind("fictional-mutation", dictID, gen, entryName)
				}
			}
		}
	}
	c.Seal()
	return c
}

// RunEntryRecheck 执行“局部替换一个字典项 -> 实际重查块数”实验。
func RunEntryRecheck(base *Container, domain string, dictID, gen uint32, entryName string) MutationResult {
	before := base.Validate()
	mutated := MutateEntry(base, domain, dictID, gen, entryName)
	after := mutated.Validate()

	var affected []string
	for _, blk := range mutated.Blocks {
		if blk.PinDictID != dictID || blk.PinGen != gen {
			continue
		}
		for _, r := range blk.Refs {
			if r.EntryName == entryName {
				affected = append(affected, blk.BlockID)
				break
			}
		}
	}
	return MutationResult{
		BeforeAccepted:       before.Accepted,
		AfterAccepted:        after.Accepted,
		BlocksNeedingRecheck: affected,
		RecheckCount:         len(affected),
		AfterReport:          after,
	}
}

func cloneContainer(c *Container) *Container {
	out := &Container{Hdr: c.Hdr}
	out.Domains = append([]Domain(nil), c.Domains...)
	out.DictGens = make([]DictGen, len(c.DictGens))
	for i, g := range c.DictGens {
		g.Entries = append([]DictEntry(nil), g.Entries...)
		out.DictGens[i] = g
	}
	out.Blocks = make([]Block, len(c.Blocks))
	for i, b := range c.Blocks {
		out.Blocks[i] = cloneBlock(b)
	}
	return out
}

func pad3(v uint32) string {
	s := itoa(v)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}
