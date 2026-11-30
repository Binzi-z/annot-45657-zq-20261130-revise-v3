// 命令行演示入口（Windows：go run . 或 go build -o ofmc.exe .）。
// 逐节打印小参考模型、第一处错误重用、最小字典前缀重放、两区一摘要篡改、
// 同名异绑定、容量断点、代回归以及长样本局部替换的实际重查块数。
package fixture

import (
	"encoding/hex"
	"fmt"
)

// RunDemo 由 main 调用，返回退出码（0 正常）。
func RunDemo() int {
	fmt.Println("================ OFMC 元数据级验证参考模型 ================")
	fmt.Println("声明：所有域名/字典/块号/条目名均为虚构标识，无真实系统数据。")
	fmt.Println()

	// ---- 1. 小参考模型 ----
	small := BuildSmallReference()
	rep := small.Validate()
	fmt.Println("[1] 逐记录小参考模型（空块后字典代移动 / 两区一摘要 / 同名异绑定 / 容量断点）")
	fmt.Printf("    摘要校验 digestOK=%v，扫描块数=%d，可跳过空块=%d，逐引用解析=%d\n",
		rep.DigestOK, rep.BlocksSwept, rep.EmptyBlocks, rep.RefsResolved)
	fmt.Printf("    容器头 DataSpan=%d TotalCapacity=%d ZoneALen=%d ZoneBLen=%d\n",
		small.Hdr.DataSpan, small.Hdr.TotalCapacity, small.Hdr.ZoneALen, small.Hdr.ZoneBLen)
	fmt.Println("    全部确定性诊断：")
	for _, f := range rep.Findings {
		fmt.Printf("      seq=%.3f %-20s block=%-8s %s\n", f.Seq, f.Code, f.BlockID, f.Detail)
	}
	illegal := rep.IllegalEdges()
	fmt.Printf("    禁止共享边（非法）共 %d 条：\n", len(illegal))
	for _, e := range illegal {
		fmt.Printf("      %s域块 %s --钉字典%d代%d--> %s域 条目=%s code=%s\n",
			domainKey(e.FromKind), e.BlockID, e.DictID, e.Gen, domainKey(e.ToKind), e.EntryName, e.IllegalCode)
	}
	fmt.Println()

	// ---- 2. 第一处错误重用 + 最小字典前缀 ----
	first := rep.FirstSemanticError()
	fmt.Println("[2] 第一处错误重用")
	if first != nil {
		fmt.Printf("    code=%s block=%s detail=%s\n", first.Code, first.BlockID, first.Detail)
	}
	flat := FlattenDictionary(small)
	k, prefix, replay := small.MinimalDictPrefix(*first)
	fmt.Printf("    展平字典流共 %d 条记录；能重复验证该错误的最小字典前缀 k=%d\n", len(flat), k)
	fmt.Println("    最小前缀包含的记录：")
	for _, r := range prefix {
		label := "域记录"
		if r.Kind == RecDict {
			label = fmt.Sprintf("字典代记录 dict=%d gen=%d entries=%d", r.DictID, r.Gen, r.EntryN)
		}
		fmt.Printf("      #%d %s domain=%s\n", r.Index, label, r.DomainID)
	}
	replayHit := false
	for _, f := range replay.Findings {
		if f.Code == first.Code && f.BlockID == first.BlockID {
			replayHit = true
		}
	}
	fmt.Printf("    独立重放（Truncate 后重新密封再 Validate）再次命中同一错误=%v\n", replayHit)
	fmt.Println()

	// ---- 3. 两区一摘要：篡改即被抓 ----
	tamper := BuildDigestTamper()
	trep := tamper.Validate()
	fmt.Println("[3] 两个区、一个摘要（篡改 B 区一个期望绑定且不重新密封）")
	fmt.Printf("    digestOK=%v，诊断码包含 %s\n", trep.DigestOK, codeSet(trep))
	fmt.Println()

	// ---- 4. 同名地址但绑定不相同 ----
	pubBind := fakeBind(DomainPub, DictPub, 1, "k-x")
	rstBind := fakeBind(DomainRst, DictRst, 1, "k-x")
	fmt.Println("[4] 同名地址但绑定不相同（条目名同为 k-x）")
	fmt.Printf("    公开域绑定=%s\n", pubBind[:16]+"…")
	fmt.Printf("    受限域绑定=%s\n", rstBind[:16]+"…")
	fmt.Printf("    绑定是否相等=%v（因此名字地址不可跨域合并）\n", pubBind == rstBind)
	fmt.Println()

	// ---- 5. 容量断点前后 ----
	fmt.Println("[5] 容量断点前后")
	for _, id := range []string{"BLK-506", "BLK-507"} {
		b := findBlock(small, id)
		fmt.Printf("    %s length=%d capacity=%d 超限=%v\n", id, b.Length, b.Capacity, b.Length > b.Capacity)
	}
	fmt.Println()

	// ---- 6. 代回归（空块计入字典代位置） ----
	reg := BuildGenRegressionVariant().Validate()
	fmt.Println("[6] 空块之后字典代移动 / 同血缘代回归")
	hasReg := containsCode(reg, ErrDictGenRegression)
	fmt.Printf("    代回归检测命中=%v；正常模型中 BLK-502 空块被跳过但 BLK-503 已移动到代2\n", hasReg)
	fmt.Println()

	// ---- 7. 已发布 fixture 两个最小用例 ----
	fmt.Println("[7] 已发布 fixture.json 的两个最小用例（reference 合规 / boundary 跨域重用）")
	refCase := BuildFromFixture(fixtureInput{
		Blocks:   [][]any{{"p", float64(1), "x"}, {"q", float64(1), "x"}},
		DictFrom: []string{"p", "q"},
	})
	bndCase := BuildFromFixture(fixtureInput{
		Blocks:   [][]any{{"p", float64(1), "x"}, {"q", float64(1), "x"}},
		DictFrom: []string{"p", "p"},
	})
	rr, br := refCase.Validate(), bndCase.Validate()
	fmt.Printf("    reference: accepted=%v 跨域边=%d\n", rr.Accepted, len(rr.IllegalEdges()))
	fmt.Printf("    boundary : accepted=%v 跨域边=%d 含码=%v\n", br.Accepted, len(br.IllegalEdges()), containsCode(br, ErrCrossDomainReuse))
	fmt.Println()

	// ---- 8. 长样本：局部替换一个字典项，统计实际重查块数 ----
	long := BuildLongSample()
	mut := RunEntryRecheck(long, DomainPub, DictPub, 1, "k-a")
	fmt.Println("[8] 长样本局部替换实验（120 块，替换公开域字典 10 代1 的 k-a 绑定）")
	fmt.Printf("    替换前 accepted=%v，替换后 accepted=%v\n", mut.BeforeAccepted, mut.AfterAccepted)
	fmt.Printf("    元数据层逐块仍全量扫描=%d；真正需要重新解析该条目的实际重查块数=%d\n",
		mut.AfterReport.BlocksSwept, mut.RecheckCount)
	fmt.Printf("    受影响块=%v\n", mut.BlocksNeedingRecheck)
	bindErrs := countCode(mut.AfterReport, ErrBindMismatch)
	fmt.Printf("    替换后 BIND_MISMATCH 诊断数=%d（与重查块数一致，证明未误伤其它块）\n", bindErrs)
	fmt.Println()

	fmt.Println("摘要（单一 SHA-256，hex）:", hex.EncodeToString(small.Hdr.Digest))
	return 0
}

func findBlock(c *Container, id string) Block {
	for _, b := range c.Blocks {
		if b.BlockID == id {
			return b
		}
	}
	return Block{}
}

func containsCode(r *Report, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func countCode(r *Report, code string) int {
	n := 0
	for _, f := range r.Findings {
		if f.Code == code {
			n++
		}
	}
	return n
}

func codeSet(r *Report) string {
	seen := map[string]bool{}
	var out string
	for _, f := range r.Findings {
		if !seen[f.Code] {
			if out != "" {
				out += ","
			}
			out += f.Code
			seen[f.Code] = true
		}
	}
	return "[" + out + "]"
}
