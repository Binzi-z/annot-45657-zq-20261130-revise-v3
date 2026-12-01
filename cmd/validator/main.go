// validator 是“合成容器供应链的字段压缩隔离验收”的 Windows Go 命令行。
//
// 用法：
//
//	validator                 # 跑内置演示矩阵 + 长样本重查，输出人类可读报告
//	validator -json           # 同上，但输出规范 JSON
//	validator -file <path>    # 读取含 cases 的 fixture.json 逐用例验证
//	validator -file <path> -json
//	validator -long 40        # 覆盖长样本的数据块数量（默认 24）
//
// 所有输入标识均为虚构（faux- / p / q），不包含任何真实供应链数据。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	fix "example.com/defensive/task45657"
)

func main() {
	filePath := flag.String("file", "", "fixture.json 路径（含 cases 数组）；留空则跑内置演示")
	asJSON := flag.Bool("json", false, "输出规范 JSON 而非文本报告")
	longN := flag.Int("long", 24, "长样本的数据块数量")
	flag.Parse()

	if *filePath != "" {
		code := runFile(*filePath, *asJSON)
		os.Exit(code)
	}
	code := runDemo(*asJSON, *longN)
	os.Exit(code)
}

// demoOutput 聚合一次演示运行的全部可复核结果。
type demoOutput struct {
	Scenarios     []scenarioResult `json:"scenarios"`
	LongSample    longResult       `json:"longSample"`
	InvariantNote string           `json:"invariantNote"`
}

type scenarioResult struct {
	Title         string             `json:"title"`
	Explain       string             `json:"explain"`
	Report        fix.DecodeReport   `json:"report"`
	Fingerprint   fix.Fingerprint    `json:"fingerprint"`
	MinimalPrefix *fix.MinimalPrefix `json:"minimalPrefix,omitempty"`
	PrefixError   string             `json:"prefixError,omitempty"`
}

type longResult struct {
	Stats           fix.RevalidationStats `json:"stats"`
	Equivalent      bool                  `json:"equivalent"`
	TargetEntry     fix.DictEntry         `json:"targetEntry"`
	DependentBlocks []string              `json:"dependentBlocks"`
}

func runDemo(asJSON bool, n int) int {
	out := demoOutput{
		InvariantNote: "解析是 (域,当前代,名)→条目的纯函数，槽位顺序与代推进完全由容器元数据决定；" +
			"受限块在本域解析失败且公开域存在同名条目时，任何合规解码器都得到同一条 forbidden-share 边，" +
			"指纹 SHA-256 因此逐解码器一致。",
	}

	for _, d := range fix.DemoSet() {
		rep := fix.Validate(d.Container)
		res := scenarioResult{
			Title: d.Title, Explain: d.Explain, Report: rep,
			Fingerprint: fix.ComputeFingerprint(rep),
		}
		if mp, err := fix.MinimalPrefixForFirstViolation(d.Container); err != nil {
			res.PrefixError = err.Error()
		} else {
			res.MinimalPrefix = mp
		}
		out.Scenarios = append(out.Scenarios, res)
	}

	sample := fix.BuildLongSample(n, 64, n*2)
	stats, equiv := fix.MeasureRevalidation(sample, "faux-replaced-digest")
	out.LongSample = longResult{
		Stats: stats, Equivalent: equiv, TargetEntry: sample.TargetEntry,
		DependentBlocks: sample.DependentIDs,
	}

	if asJSON {
		emit(out)
		return 0
	}
	printDemo(out)
	return 0
}

func runFile(path string, asJSON bool) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read file:", err)
		return 2
	}
	var doc struct {
		Cases []fix.FixtureCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Fprintln(os.Stderr, "parse fixture:", err)
		return 2
	}

	type fileResult struct {
		ID          string             `json:"id"`
		Report      fix.DecodeReport   `json:"report"`
		Fingerprint fix.Fingerprint    `json:"fingerprint"`
		Minimal     *fix.MinimalPrefix `json:"minimalPrefix,omitempty"`
		PrefixError string             `json:"prefixError,omitempty"`
	}
	var results []fileResult
	exitCode := 0
	for _, tc := range doc.Cases {
		c, err := fix.FromFixture("fixture-"+tc.ID, tc.Input, 64, len(tc.Input.Blocks)+1)
		if err != nil {
			fmt.Fprintln(os.Stderr, tc.ID, "mapping:", err)
			exitCode = 2
			continue
		}
		rep := fix.Validate(c)
		fr := fileResult{ID: tc.ID, Report: rep, Fingerprint: fix.ComputeFingerprint(rep)}
		if mp, err := fix.MinimalPrefixForFirstViolation(c); err != nil {
			fr.PrefixError = err.Error()
		} else {
			fr.Minimal = mp
			exitCode = 1
		}
		results = append(results, fr)
	}

	if asJSON {
		emit(results)
		return exitCode
	}
	for _, r := range results {
		fmt.Println("================================================================")
		fmt.Println("fixture 用例:", r.ID)
		printReport(r.Report)
		fmt.Println("结果指纹 SHA-256:", r.Fingerprint.SHA256)
		if r.Minimal != nil {
			fmt.Printf("第一处错误重用: slot=%d block=%q code=%s ref=%q\n",
				r.Minimal.Target.Slot, r.Minimal.Target.BlockID,
				r.Minimal.Target.Code, r.Minimal.Target.RefName)
			fmt.Printf("可重复验证的最小字典前缀: %d 个条目 (复现=%v)\n",
				r.Minimal.Length, r.Minimal.RecheckOK)
		} else {
			fmt.Println("无违规，最小前缀不适用:", r.PrefixError)
		}
	}
	return exitCode
}

func emit(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, "encode:", err)
	}
}

func printDemo(out demoOutput) {
	for _, s := range out.Scenarios {
		fmt.Println("================================================================")
		fmt.Println("场景:", s.Title)
		fmt.Println("说明:", s.Explain)
		printReport(s.Report)
		fmt.Println("结果指纹 SHA-256:", s.Fingerprint.SHA256)
		if s.MinimalPrefix != nil {
			mp := s.MinimalPrefix
			fmt.Printf("第一处错误重用: slot=%d block=%q code=%s ref=%q\n",
				mp.Target.Slot, mp.Target.BlockID, mp.Target.Code, mp.Target.RefName)
			fmt.Printf("可重复验证的最小字典前缀: %d 个条目\n", mp.Length)
			for _, e := range mp.Entries {
				fmt.Printf("    - %s  digest=%q\n", e.Key(), e.Digest)
			}
			fmt.Println("用该前缀重解码复现同一首错:", mp.RecheckOK)
		} else {
			fmt.Println("无违规（合规容器），最小前缀不适用:", s.PrefixError)
		}
	}
	fmt.Println("================================================================")
	fmt.Println("长样本：局部替换一个字典项后的实际重查")
	lr := out.LongSample
	fmt.Printf("目标绑定: %s\n", lr.TargetEntry.Key())
	fmt.Printf("总槽位=%d  全量重查块数=%d  局部重查块数=%d  跳过空块=%d\n",
		lr.Stats.TotalBlocks, lr.Stats.FullRecheckBlocks, lr.Stats.LocalRecheckBlocks, lr.Stats.SkippedEmptySlots)
	fmt.Println("局部与全量结果等价:", lr.Equivalent)
	fmt.Println("实际受影响块:", lr.DependentBlocks)
	fmt.Println("================================================================")
	fmt.Println("不变量:", out.InvariantNote)
}

func printReport(rep fix.DecodeReport) {
	lay := rep.Layout
	fmt.Printf("布局: slotSize=%d capacity=%d used=%d fits=%v\n",
		lay.SlotSize, lay.Capacity, lay.Used, lay.Fits)
	for _, tr := range rep.Traces {
		flag := ""
		if tr.Empty {
			flag = fmt.Sprintf(" [空块跳过 代 %d→%d]", tr.GenBefore, tr.GenAfter)
		}
		fmt.Printf("  slot=%d offset=%d block=%s domain=%s%s 解析边=%d\n",
			tr.Slot, tr.Offset, tr.BlockID, tr.Domain, flag, len(tr.Resolved))
	}
	if rep.OK {
		fmt.Println("判定: 合规，恢复边数 =", len(rep.Edges))
		return
	}
	for _, v := range rep.Violations {
		extra := ""
		if v.PublicEntryKey != "" {
			extra = " -> 误引公开域条目 " + v.PublicEntryKey
		}
		fmt.Printf("判定: 违规 %s slot=%d block=%q ref=%q%s\n       %s\n",
			v.Code, v.Slot, v.BlockID, v.RefName, extra, v.Message)
	}
}
