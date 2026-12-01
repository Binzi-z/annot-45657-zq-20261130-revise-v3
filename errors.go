package fixture

import "errors"

// 最小前缀搜索的哨兵错误。
var (
	// ErrNoViolation 表示容器完全合规，没有可复现的首错。
	ErrNoViolation = errors.New("container is compliant: no violation to reproduce")
	// ErrPrefixNotReproducible 表示即使使用完整字典也无法稳定复现（理论上不应发生）。
	ErrPrefixNotReproducible = errors.New("no dictionary prefix reproduces the first violation")
)
