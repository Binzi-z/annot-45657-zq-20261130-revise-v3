package fixture

import (
	"fmt"
	"sort"
)

// 违规代码。验证器只在元数据层面判定，不接触压缩载荷。
const (
	ViolationUnknownDomain      = "unknown-domain"
	ViolationCapacityOverflow   = "capacity-overflow"
	ViolationStaleGeneration    = "stale-generation"
	ViolationFutureGeneration   = "future-generation"
	ViolationForbiddenShare     = "forbidden-share"        // 受限块引用公开域同名条目
	ViolationCrossDomainRef     = "cross-domain-reference" // 其它方向的跨域引用
	ViolationUnresolvedName     = "unresolved-name"
	ViolationDictionaryConflict = "dictionary-conflict"
)

// Edge 是一条成功解析出的“块 → 字典条目”引用边。
// BindingKey 把 (域, 代, 名) 绑定一起携带，因此即便两条边 Name 或
// Digest 相同，只要绑定不同就是不同的边，不会被合并。
type Edge struct {
	Slot       int    `json:"slot"`
	BlockID    string `json:"blockId"`
	Domain     Domain `json:"domain"`
	RefName    string `json:"refName"`
	Gen        int    `json:"gen"`
	BindingKey string `json:"bindingKey"`
	Digest     string `json:"digest"`
}

// RecordTrace 是逐记录参考模型对单个槽位的完整推演结果。
type RecordTrace struct {
	Slot      int        `json:"slot"`
	Offset    int        `json:"offset"`
	BlockID   string     `json:"blockId"`
	Domain    Domain     `json:"domain"`
	Empty     bool       `json:"empty"`
	Skipped   bool       `json:"skipped"`
	GenBefore int        `json:"genBefore"`
	GenAfter  int        `json:"genAfter"`
	Resolved  []Edge     `json:"resolved"`
	Violation *Violation `json:"violation,omitempty"`
}

// Violation 描述一次违规。ForbiddenShare 会额外给出被误引用的
// 公开域条目绑定键，便于精确定位“禁止共享的边”。
type Violation struct {
	Code           string `json:"code"`
	Slot           int    `json:"slot"`
	BlockID        string `json:"blockId"`
	Domain         Domain `json:"domain"`
	RefName        string `json:"refName,omitempty"`
	Message        string `json:"message"`
	PublicEntryKey string `json:"publicEntryKey,omitempty"`
}

func (v Violation) Error() string {
	return fmt.Sprintf("%s at slot %d block %q: %s", v.Code, v.Slot, v.BlockID, v.Message)
}

// DecodeReport 是一次完整参考解码的确定性结果。
type DecodeReport struct {
	OK         bool           `json:"ok"`
	Layout     LayoutReport   `json:"layout"`
	Traces     []RecordTrace  `json:"traces"`
	Edges      []Edge         `json:"edges"`
	Violations []Violation    `json:"violations"`
	FinalGen   map[Domain]int `json:"finalGen"`
}

// FirstViolation 返回槽位顺序上的第一处错误（“第一处错误重用”）。
func (r DecodeReport) FirstViolation() *Violation {
	if len(r.Violations) == 0 {
		return nil
	}
	v := r.Violations[0]
	return &v
}

// Decode 用逐记录参考模型解码整个容器。
//
// 推演规则（全部确定、无随机量）：
//  1. 每个域维护一个“当前代”，初值为 1；
//  2. 按槽位顺序处理块，空块跳过解码但把本域当前代 += GenAdvance；
//  3. 非空块声明的 Gen 必须等于本域当前代，否则记代漂移违规；
//  4. 每个引用只在“本域、当前代”内按名解析；
//     受限块解析失败而公开域存在同名条目时，记 forbidden-share
//     ——这就是题目要求所有合规解码器一致恢复的“禁止共享的边”；
//  5. 容量越界单独记 capacity-overflow。
//
// 因为 (域, 当前代, 名) → 条目是字典上的纯函数，槽位顺序与代推进又
// 完全由容器元数据决定，所以任何合规解码器都会得到逐边相同的结果。
func Decode(c Container) DecodeReport {
	rep := DecodeReport{Layout: Layout(c), FinalGen: map[Domain]int{}}
	dict, err := BuildDictionary(c.Entries)
	if err != nil {
		rep.Violations = append(rep.Violations, Violation{
			Code: ViolationDictionaryConflict, Slot: -1, Message: err.Error(),
		})
		// 用空字典兜底，使后续逐记录推演仍可运行并报 unresolved，而非崩溃。
		dict, _ = BuildDictionary(nil)
	}

	currentGen := map[Domain]int{DomainPublic: 1, DomainRestricted: 1}
	addViolation := func(code string, slot int, b Block, ref, msg, pubKey string) {
		rep.Violations = append(rep.Violations, Violation{
			Code: code, Slot: slot, BlockID: string(b.ID), Domain: b.Domain,
			RefName: ref, Message: msg, PublicEntryKey: pubKey,
		})
	}

	if !rep.Layout.Fits {
		rep.Violations = append(rep.Violations, Violation{
			Code:    ViolationCapacityOverflow,
			Slot:    rep.Layout.Capacity,
			Message: fmt.Sprintf("used %d slots > capacity %d", rep.Layout.Used, rep.Layout.Capacity),
		})
	}

	for slot, b := range c.Blocks {
		if !b.Domain.Valid() {
			addViolation(ViolationUnknownDomain, slot, b, "",
				fmt.Sprintf("unknown domain %q", b.Domain), "")
			continue
		}
		before := currentGen[b.Domain]
		tr := RecordTrace{
			Slot: slot, Offset: slot * c.SlotSize, BlockID: string(b.ID),
			Domain: b.Domain, GenBefore: before, GenAfter: before,
		}

		if b.IsEmpty() {
			// 空块：允许跳过，但固定占据槽位并推动本域字典代。
			tr.Empty, tr.Skipped = true, true
			currentGen[b.Domain] += b.GenAdvance
			tr.GenAfter = currentGen[b.Domain]
			rep.Traces = append(rep.Traces, tr)
			continue
		}

		// 非空块：校验它写入时的字典代是否仍是当前代。
		switch {
		case b.Gen < before:
			addViolation(ViolationStaleGeneration, slot, b, "",
				fmt.Sprintf("block gen %d < current gen %d (dictionary moved on)", b.Gen, before), "")
		case b.Gen > before:
			addViolation(ViolationFutureGeneration, slot, b, "",
				fmt.Sprintf("block gen %d > current gen %d", b.Gen, before), "")
		}

		for _, name := range b.Refs {
			if entry, ok := dict.Lookup(b.Domain, before, name); ok {
				e := Edge{
					Slot: slot, BlockID: string(b.ID), Domain: b.Domain, RefName: name,
					Gen: before, BindingKey: entry.Key(), Digest: entry.Digest,
				}
				tr.Resolved = append(tr.Resolved, e)
				rep.Edges = append(rep.Edges, e)
				continue
			}
			// 本域当前代解析失败：判定是否构成跨域同名重用。
			if pubKey, sameName := findSameNameOtherDomain(dict, b.Domain, name); sameName {
				if b.Domain == DomainRestricted {
					addViolation(ViolationForbiddenShare, slot, b, name,
						fmt.Sprintf("restricted block reuses public-domain same-name entry %q", name), pubKey)
				} else {
					addViolation(ViolationCrossDomainRef, slot, b, name,
						fmt.Sprintf("public block references restricted-domain entry %q", name), pubKey)
				}
				continue
			}
			addViolation(ViolationUnresolvedName, slot, b, name,
				fmt.Sprintf("name %q not found in domain %q gen %d", name, b.Domain, before), "")
		}

		tr.GenAfter = before
		rep.Traces = append(rep.Traces, tr)
	}

	rep.FinalGen[DomainPublic] = currentGen[DomainPublic]
	rep.FinalGen[DomainRestricted] = currentGen[DomainRestricted]
	rep.OK = len(rep.Violations) == 0
	return rep
}

// findSameNameOtherDomain 在“另一个域”的任意代里查找同名条目。
// 返回该条目的绑定键（确定性地取规范排序后的第一个）。
func findSameNameOtherDomain(dict *Dictionary, self Domain, name string) (string, bool) {
	var hits []DictEntry
	for _, e := range dict.Entries() {
		if e.Owner != self && e.Name == name {
			hits = append(hits, e)
		}
	}
	if len(hits) == 0 {
		return "", false
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Key() < hits[j].Key() })
	return hits[0].Key(), true
}
