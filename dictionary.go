package fixture

import (
	"fmt"
	"sort"
)

// Dictionary 是按 (域, 代, 名) 索引的版本化字典。
// 同名条目可以分属不同域/不同代，各自独立绑定，绝不按名或摘要合并。
type Dictionary struct {
	byKey  map[string]DictEntry
	order  []string // 插入顺序，保证枚举确定
	dupErr error
}

// BuildDictionary 构造字典并检测冲突：同一 (域, 代, 名) 只允许一个绑定。
// 跨域同名不是冲突（域不同 → Key 不同），但它们是两个独立条目。
func BuildDictionary(entries []DictEntry) (*Dictionary, error) {
	d := &Dictionary{byKey: make(map[string]DictEntry)}
	for _, e := range entries {
		if !e.Owner.Valid() {
			return nil, fmt.Errorf("entry %q: unknown domain %q", e.Name, e.Owner)
		}
		if e.Gen < 1 {
			return nil, fmt.Errorf("entry %q: generation must be >= 1, got %d", e.Name, e.Gen)
		}
		key := e.Key()
		if _, exists := d.byKey[key]; exists {
			return nil, fmt.Errorf("dictionary conflict: duplicate binding for %s", key)
		}
		d.byKey[key] = e
		d.order = append(d.order, key)
	}
	return d, nil
}

// Lookup 在“指定域、指定代”内按名解析条目。
// 第二个返回值报告是否命中。注意：本方法只在单域单代内查找，
// 不会回退到别的域——跨域回退正是被禁止的共享边。
func (d *Dictionary) Lookup(owner Domain, gen int, name string) (DictEntry, bool) {
	e, ok := d.byKey[string(owner)+"/"+name+"@g"+fmt.Sprint(gen)]
	return e, ok
}

// Entries 返回按 Key 排序后的条目，供指纹等需要确定性顺序的场景使用。
func (d *Dictionary) Entries() []DictEntry {
	keys := append([]string(nil), d.order...)
	sort.Strings(keys)
	out := make([]DictEntry, 0, len(keys))
	for _, k := range keys {
		out = append(out, d.byKey[k])
	}
	return out
}

// Prefix 返回字典的前 n 个条目（按规范排序），用于“最小字典前缀”裁剪。
func (d *Dictionary) Prefix(n int) []DictEntry {
	all := d.Entries()
	if n > len(all) {
		n = len(all)
	}
	return append([]DictEntry(nil), all[:n]...)
}
