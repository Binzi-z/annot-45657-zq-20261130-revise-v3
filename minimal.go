package fixture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Fingerprint 是参考解码结果的稳定指纹：只纳入逐边结果与违规，
// 任何合规解码器只要恢复出相同的边/违规，就会得到相同哈希。
type Fingerprint struct {
	OK         bool           `json:"ok"`
	Edges      []Edge         `json:"edges"`
	Violations []Violation    `json:"violations"`
	FinalGen   map[Domain]int `json:"finalGen"`
	SHA256     string         `json:"sha256"`
}

// ComputeFingerprint 对解码报告取规范 JSON（map 键按字典序）后求 SHA-256。
func ComputeFingerprint(rep DecodeReport) Fingerprint {
	fp := Fingerprint{OK: rep.OK, Edges: rep.Edges, Violations: rep.Violations, FinalGen: rep.FinalGen}
	if fp.Edges == nil {
		fp.Edges = []Edge{}
	}
	if fp.Violations == nil {
		fp.Violations = []Violation{}
	}
	raw, _ := json.Marshal(struct {
		OK         bool           `json:"ok"`
		Edges      []Edge         `json:"edges"`
		Violations []Violation    `json:"violations"`
		FinalGen   map[Domain]int `json:"finalGen"`
	}{fp.OK, fp.Edges, fp.Violations, fp.FinalGen})
	sum := sha256.Sum256(raw)
	fp.SHA256 = hex.EncodeToString(sum[:])
	return fp
}

// MinimalPrefix 是“能重复验证同一首错”的最小字典前缀。
type MinimalPrefix struct {
	Length    int         `json:"length"`    // 前缀条目数（0 表示无需任何字典条目即可复现）
	Entries   []DictEntry `json:"entries"`   // 前缀内容（规范排序后的前 Length 项）
	Target    Violation   `json:"target"`    // 要复现的首错
	RecheckOK bool        `json:"recheckOK"` // 用该前缀重解码是否复现同一 (code,slot,ref)
}

// MinimalPrefixForFirstViolation 二分/线性地找到最小 n，使字典只保留
// 规范排序后的前 n 个条目时，重解码仍在同一槽位、同一引用上复现首错。
//
// 可行性随 n 单调：前缀越长信息越多，一旦复现，更长的前缀也会复现，
// 因此从 0 起线性取首个可行 n 即全局最小，且任何人重跑都得到同一结果。
func MinimalPrefixForFirstViolation(c Container) (*MinimalPrefix, error) {
	full := Decode(c)
	target := full.FirstViolation()
	if target == nil {
		return nil, ErrNoViolation
	}
	dict, err := BuildDictionary(c.Entries)
	if err != nil {
		return nil, err
	}
	same := func(rep DecodeReport) bool {
		v := rep.FirstViolation()
		if v == nil {
			return false
		}
		return v.Code == target.Code && v.Slot == target.Slot && v.RefName == target.RefName
	}

	total := len(dict.Entries())
	for n := 0; n <= total; n++ {
		sub := c
		sub.Entries = dict.Prefix(n)
		if same(Decode(sub)) {
			return &MinimalPrefix{
				Length: n, Entries: dict.Prefix(n), Target: *target, RecheckOK: true,
			}, nil
		}
	}
	return nil, ErrPrefixNotReproducible
}

// Validate 是便捷入口：返回完整解码报告。
func Validate(c Container) DecodeReport { return Decode(c) }
