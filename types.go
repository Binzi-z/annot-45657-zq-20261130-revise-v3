// Package fixture 实现“合成容器供应链的字段压缩隔离验收”的元数据级验证器。
//
// 它不做任何真实压缩，只在元数据层面完整模拟：
//   - 子块在定长槽位中的位置（含允许跳过的空块）；
//   - 版本化字典的“代”（generation），以及空块如何推动代移动；
//   - 容器容量在断点前后的接受/拒绝；
//   - 受限（restricted）保护域对公开（public）域同名条目的禁止共享边。
package fixture

import "fmt"

// Domain 是保护域标识。两个域互不信任：公开域可以自由共享，
// 受限域可以在域内共享，但绝不能引用公开域的同名条目。
type Domain string

const (
	DomainPublic     Domain = "public"
	DomainRestricted Domain = "restricted"
)

// Valid 报告域本身是否为已知值。
func (d Domain) Valid() bool {
	return d == DomainPublic || d == DomainRestricted
}

// DictEntry 是版本化字典中的一个条目（只保留元数据，不保留压缩载荷）。
//
// Name 是压缩名（“同名地址”）；Gen 是该条目所属字典代；
// Owner 是条目绑定的保护域；Digest 是条目摘要。
// 不同域可以出现 Name 相同的条目，但 Owner/绑定不同，绝不能因为
// Name 或 Digest 相同就合并。
type DictEntry struct {
	Name   string `json:"name"`
	Gen    int    `json:"gen"`
	Owner  Domain `json:"owner"`
	Digest string `json:"digest"`
}

// Key 是条目在全局字典里的唯一键：同名条目靠 (域, 代) 区分。
func (e DictEntry) Key() string {
	return string(e.Owner) + "/" + e.Name + "@g" + fmt.Sprint(e.Gen)
}

// Block 是一个子块的元数据。
//
// GenAdvance>0 表示该块是空块：解码时跳过它，并把当前域的字典代
// 向前推进 GenAdvance。空块仍占用一个定长槽位，因此会改变后续块位置。
// Refs 引用字典条目的 Name；引用必须在“本域、当前代”内解析。
type Block struct {
	ID         Domain   `json:"id"`         // 块标识（虚构）
	Domain     Domain   `json:"domain"`     // 块所属保护域
	Gen        int      `json:"gen"`        // 块写入时声明的字典代
	Digest     string   `json:"digest"`     // 块摘要（两个块可以相同）
	GenAdvance int      `json:"genAdvance"` // 空块：跳过并推进本域代
	Refs       []string `json:"refs"`       // 对字典条目的按名引用
}

// IsEmpty 报告该块是否为可跳过的空块。
func (b Block) IsEmpty() bool { return b.GenAdvance > 0 }

// Container 是导出的自定长离线容器（元数据视图）。
type Container struct {
	Name     string      `json:"name"`
	SlotSize int         `json:"slotSize"` // 每个槽位的定长容量单位
	Capacity int         `json:"capacity"` // 槽位总数（定长断点）
	Entries  []DictEntry `json:"entries"`  // 版本化字典
	Blocks   []Block     `json:"blocks"`   // 按顺序排布的子块
}
