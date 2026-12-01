package fixture

import (
	"fmt"
)

// FixtureInput 是 fixture.json 中的原始输入形状：
// 每个块是 [标识, 字典代, 引用名] 三元组，dictFrom[i] 给出第 i 个块
// 所引用字典条目的来源块（条目绑定到来源块所在的保护域）。
type FixtureInput struct {
	Blocks   [][]any  `json:"blocks"`
	DictFrom []string `json:"dictFrom"`
}

// FixtureCase 是带标识的一条 fixture 用例。
type FixtureCase struct {
	ID    string       `json:"id"`
	Input FixtureInput `json:"input"`
}

// defaultDomainPolicy 是把虚构块标识映射到保护域的固定策略表。
// p 落在公开域，q 落在受限域；未知标识默认按受限处理（更保守）。
var defaultDomainPolicy = map[string]Domain{
	"p": DomainPublic,
	"q": DomainRestricted,
}

// DomainOf 返回块标识在固定策略下所属的保护域。
func DomainOf(blockID string) Domain {
	if d, ok := defaultDomainPolicy[blockID]; ok {
		return d
	}
	return DomainRestricted
}

// FromFixture 把原始 fixture 输入提升为完整容器。
//
// 映射规则（确定、可重复）：
//   - 三元组 [id, gen, ref] → 块 id，域由 DomainOf(id) 决定，引用 ref；
//   - dictFrom[i] → 块 i 所引用条目的来源，条目绑定到来源块的域；
//     因此 dictFrom=["p","q"] 时 "x" 在两个域各有独立绑定（合规），
//     dictFrom=["p","p"] 时受限块 q 只能见到公开域 "x"（forbidden-share）。
func FromFixture(name string, in FixtureInput, slotSize, capacity int) (Container, error) {
	c := Container{Name: name, SlotSize: slotSize, Capacity: capacity}
	if len(in.Blocks) != len(in.DictFrom) {
		return c, fmt.Errorf("fixture malformed: %d blocks but %d dictFrom", len(in.Blocks), len(in.DictFrom))
	}
	seen := map[string]bool{}
	for i, tuple := range in.Blocks {
		if len(tuple) != 3 {
			return c, fmt.Errorf("fixture malformed: block %d is not a 3-tuple", i)
		}
		id, _ := tuple[0].(string)
		genNum, _ := tuple[1].(float64)
		ref, _ := tuple[2].(string)
		if id == "" || ref == "" {
			return c, fmt.Errorf("fixture malformed: block %d missing id/ref", i)
		}
		c.Blocks = append(c.Blocks, Block{
			ID: Domain(id), Gen: int(genNum), Domain: DomainOf(id), Refs: []string{ref},
		})

		// 为该引用构造来源域绑定的字典条目；同 (域,代,名) 只构造一次。
		owner := DomainOf(in.DictFrom[i])
		e := DictEntry{
			Name: ref, Gen: int(genNum), Owner: owner,
			Digest: "dgst-" + ref + "-" + in.DictFrom[i],
		}
		if !seen[e.Key()] {
			seen[e.Key()] = true
			c.Entries = append(c.Entries, e)
		}
	}
	return c, nil
}
