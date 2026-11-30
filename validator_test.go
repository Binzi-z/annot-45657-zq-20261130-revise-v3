package fixture

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// 小参考模型：摘要成立、恰好两处语义错误（跨域重用 + 容量超限），
// 且第一处语义错误就是题面要求的“第一处错误重用”。
func TestSmallReferenceFirstErrorReuse(t *testing.T) {
	c := BuildSmallReference()
	r := c.Validate()

	if !r.DigestOK {
		t.Fatal("合规容器两区一摘要应当通过")
	}
	if r.EmptyBlocks != 1 {
		t.Fatalf("可跳过空块数=%d，期望 1", r.EmptyBlocks)
	}
	first := r.FirstSemanticError()
	if first == nil || first.Code != ErrCrossDomainReuse || first.BlockID != "BLK-505" {
		t.Fatalf("第一处语义错误应为 BLK-505 跨域重用，得到 %+v", first)
	}
	if !containsCode(r, ErrCapacityExceeded) {
		t.Fatal("容量断点块 BLK-507 必须报 CAPACITY_EXCEEDED")
	}
	edges := r.IllegalEdges()
	if len(edges) != 1 || edges[0].FromDomain != DomainRst || edges[0].ToDomain != DomainPub {
		t.Fatalf("禁止共享边数量/方向错误: %+v", edges)
	}
}

// 最小字典前缀：k=7 即可独立重放出同一跨域重用错误，且 k 是最小值；
// 更小的前缀因为字典代缺失只能得到 DICT_PIN_UNKNOWN。
func TestMinimalDictPrefixReplay(t *testing.T) {
	c := BuildSmallReference()
	r := c.Validate()
	first := r.FirstSemanticError()

	k, prefix, replay := c.MinimalDictPrefix(*first)
	if k != 6 {
		t.Fatalf("最小字典前缀应为 6，得到 %d", k)
	}
	if len(prefix) != 6 || prefix[5].Kind != RecDict || prefix[5].DictID != DictPub || prefix[5].Gen != 2 {
		t.Fatalf("最小前缀末端应是公开字典代2记录: %+v", prefix)
	}
	hit := false
	for _, f := range replay.Findings {
		if f.Code == ErrCrossDomainReuse && f.BlockID == "BLK-505" {
			hit = true
		}
	}
	if !hit {
		t.Fatal("最小前缀独立重放必须再次命中同一错误码与同一块")
	}
	// k-1 时目标代不存在，只能报钉未知，不能产生跨域重用。
	smaller := c.Truncate(k - 1).Validate()
	if containsCode(smaller, ErrCrossDomainReuse) {
		t.Fatal("更短前缀不应能判定跨域重用")
	}
	if !containsCode(smaller, ErrDictPinUnknown) {
		t.Fatal("更短前缀应报 DICT_PIN_UNKNOWN")
	}
}

// 两个区一个摘要：篡改 B 区而不重新密封必然被摘要抓住；重新密封后摘要恢复。
func TestTwoZonesOneDigest(t *testing.T) {
	tampered := BuildDigestTamper()
	if tampered.Validate().DigestOK {
		t.Fatal("被篡改容器摘要必须失配")
	}
	tampered.Seal()
	if !tampered.Validate().DigestOK {
		t.Fatal("重新密封后摘要应当恢复一致")
	}
	// A 区与 B 区交换内容不会产生同摘要（域标记 + 长度前缀防拼接）。
	c := BuildSmallReference()
	a := EncodeZoneA(c.Domains, c.DictGens)
	b := EncodeZoneB(c.Blocks)
	if bytes.Equal(TwoZoneDigest(a, b), TwoZoneDigest(b, a)) {
		t.Fatal("A/B 两区交换后摘要不得相同")
	}
}

// 同名地址但绑定不相同：k-x 在两个域的 fakeBind 四元组不同，绑定必然不同。
func TestSameNameDifferentBinding(t *testing.T) {
	pub := fakeBind(DomainPub, DictPub, 1, "k-x")
	rst := fakeBind(DomainRst, DictRst, 1, "k-x")
	if pub == rst {
		t.Fatal("同名条目跨域绑定必须不同")
	}
	// 容器内 BLK-504 用受限域 k-x 的期望绑定，不会与公开域 k-x 混淆。
	c := BuildSmallReference()
	for _, f := range c.Validate().Findings {
		if f.BlockID == "BLK-504" && f.Code == ErrBindMismatch {
			t.Fatal("同域同名条目不应误报绑定不匹配")
		}
	}
}

// 容量断点前后：满载块合规，超 1 字节块报错。
func TestCapacityBoundary(t *testing.T) {
	c := BuildSmallReference()
	r := c.Validate()
	for _, f := range r.Findings {
		if f.BlockID == "BLK-506" {
			t.Fatalf("满载块 BLK-506 不应有诊断: %+v", f)
		}
	}
	ok := false
	for _, f := range r.Findings {
		if f.BlockID == "BLK-507" && f.Code == ErrCapacityExceeded {
			ok = true
		}
	}
	if !ok {
		t.Fatal("BLK-507 超容量 1 字节必须报错")
	}
}

// 空块之后字典代移动：正常模型代单调；把后续块拉回旧代即触发代回归。
func TestEmptyBlockAndGenMovement(t *testing.T) {
	base := BuildSmallReference().Validate()
	if containsCode(base, ErrDictGenRegression) {
		t.Fatal("正常小参考模型不应有代回归")
	}
	reg := BuildGenRegressionVariant().Validate()
	if !containsCode(reg, ErrDictGenRegression) {
		t.Fatal("空块计入代位置后，回退旧代必须触发 DICT_GEN_REGRESSION")
	}
}

// 确定性：同一容器重复验证，Finding 序列与 Edge 序列逐字节相同。
func TestDeterministicRecovery(t *testing.T) {
	c := BuildSmallReference()
	r1 := c.Validate()
	r2 := c.Validate()
	if len(r1.Findings) != len(r2.Findings) || len(r1.Edges) != len(r2.Edges) {
		t.Fatal("两次验证结果长度不同")
	}
	for i := range r1.Findings {
		if r1.Findings[i] != r2.Findings[i] {
			t.Fatalf("Finding 不确定: %+v != %+v", r1.Findings[i], r2.Findings[i])
		}
	}
	for i := range r1.Edges {
		if r1.Edges[i] != r2.Edges[i] {
			t.Fatalf("Edge 不确定: %+v != %+v", r1.Edges[i], r2.Edges[i])
		}
	}
}

// 长样本：局部替换一个字典项，实际重查块数 == 受影响块数 == BIND_MISMATCH 数。
func TestLongSampleLocalMutationRecheck(t *testing.T) {
	long := BuildLongSample()
	if !long.Validate().Accepted {
		t.Fatal("长样本基线必须合规")
	}
	if long.Validate().BlocksSwept != longBlocks {
		t.Fatalf("长样本块数应为 %d", longBlocks)
	}
	mut := RunEntryRecheck(long, DomainPub, DictPub, 1, "k-a")
	if !mut.BeforeAccepted || mut.AfterAccepted {
		t.Fatal("替换前应合规、替换后应出现绑定不匹配")
	}
	if mut.RecheckCount == 0 {
		t.Fatal("应至少有一个块引用被替换条目")
	}
	if mut.RecheckCount != countCode(mut.AfterReport, ErrBindMismatch) {
		t.Fatal("实际重查块数必须与 BIND_MISMATCH 诊断数相等")
	}
	// 独立推导受影响集合：仅钉 dict10/gen1 且引用 k-a 的公开块。
	var expect []string
	for _, blk := range long.Blocks {
		if blk.PinDictID == DictPub && blk.PinGen == 1 {
			for _, rr := range blk.Refs {
				if rr.EntryName == "k-a" {
					expect = append(expect, blk.BlockID)
				}
			}
		}
	}
	if len(expect) != mut.RecheckCount {
		t.Fatalf("推导受影响块数=%d 与重查块数=%d 不一致", len(expect), mut.RecheckCount)
	}
}

// 已发布 fixture 的两个最小输入：reference 合规、boundary 跨域重用。
func TestFixtureAdaptedCases(t *testing.T) {
	raw, err := os.ReadFile("fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			ID    string       `json:"id"`
			Input fixtureInput `json:"input"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ref := BuildFromFixture(doc.Cases[0].Input).Validate()
	bnd := BuildFromFixture(doc.Cases[1].Input).Validate()
	if !ref.Accepted || len(ref.IllegalEdges()) != 0 {
		t.Fatal("reference 用例应当合规且无非法边")
	}
	if bnd.Accepted || !containsCode(bnd, ErrCrossDomainReuse) {
		t.Fatal("boundary 用例必须报跨域重用")
	}
}

// 位置重叠检测：构造两个占用区间相交的块。
func TestPositionOverlap(t *testing.T) {
	c := BuildSmallReference()
	c.Blocks[0].Offset = 100
	c.Blocks[0].Length = 20 // 与 BLK-503(96,48) 相交
	c.Seal()
	if !containsCode(c.Validate(), ErrPositionOverlap) {
		t.Fatal("相交位置区间必须报 POSITION_OVERLAP")
	}
}
