// Package fixture 实现一个完全虚构的离线“自定长”容器 OFMC（Offline
// Fixed-width Manifest Container）的元数据级验证参考模型。
//
// 自定长含义：容器头与每条记录都由定宽二进制字段组成，变长字符串/摘要用
// 显式 uint16 长度前缀界定，因此离线扫描器无需外部 schema 或分隔符即可逐记录
// 定位边界。所有标识（魔数、域名、字典名、块号、条目名）均为虚构。
package fixture

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// 虚构格式常量。
const (
	MagicOFMC   = "OFMC0001" // 8 字节虚构魔数
	VersionOFMC = uint16(1)  // 格式版本

	DigestInputVersion = "OFMC-DIGEST-V1" // 摘要域分隔命名空间，防止两区被拼接混淆

	RecDomain = uint16(1) // 展平字典流中的“域记录”
	RecDict   = uint16(2) // 展平字典流中的“字典代记录”

	DomainPublic     = uint8(1) // 公开保护域
	DomainRestricted = uint8(2) // 受限保护域
)

// Header 是定宽容器头（Digest 之外的字段全部参与长度/容量自描述）。
type Header struct {
	Magic         string // 8 字节
	Version       uint16
	HeaderLen     uint32 // 本头自身字节数，允许未来变长扩展
	DataSpan      uint64 // 所有子块占用到的最大逻辑末端（位置模拟的上界）
	TotalCapacity uint64 // 所有子块容量之和
	ZoneALen      uint64 // A 区规范字节长度（域 + 字典代）
	ZoneBLen      uint64 // B 区规范字节长度（块 + 引用）
	DomainCount   uint32
	DictGenCount  uint32
	BlockCount    uint32
	Digest        []byte // 两区合并后的单一摘要 SHA-256（32 字节）
	Reserved      [16]byte
}

// Domain 是保护域记录。同名域只允许出现一次。
type Domain struct {
	DomainID   string // 虚构域标识
	Kind       uint8  // DomainPublic / DomainRestricted
	ZoneOrd    uint32 // 在 A 区中的序号
	BindingURI string // 虚构绑定来源（例如虚构 KMS 租户 URL）
}

// DictEntry 是字典代内的一个命名条目。同名条目在不同域/代中是不同绑定。
type DictEntry struct {
	Name string
	Bind string // 虚构绑定摘要（hex），由 fakeBind 确定性生成
}

// DictGen 是某个字典的一个不可变版本（“代”）。字典可在同一域的多个块间共享。
type DictGen struct {
	DomainID   string
	DictID     uint32
	Gen        uint32 // 从 1 开始，单调递增
	Entries    []DictEntry
	SourceZone uint8  // 冗余记录该代归属的保护域，供跨域检查
	RecordOrd  uint32 // 在 A 区字典代序列中的序号
}

// Ref 是块内逐记录引用：按“名字地址”在块所钉的字典代中解析，并核对绑定。
type Ref struct {
	EntryName  string
	ExpectBind string // 合规解码必须恢复出的绑定；不一致即 BIND_MISMATCH
}

// Block 模拟一个子块的全部元数据：位置、容量、可跳过空块、所钉字典版本。
type Block struct {
	BlockID   string
	Offset    uint64 // 逻辑负载区中的起始位置
	Length    uint64 // 实际占用字节
	Capacity  uint64 // 配额上限；Length 超过 Capacity 即容量断点错误
	DomainID  string // 块所属保护域
	PinDictID uint32 // 块钉住的字典
	PinGen    uint32 // 块钉住的字典代（版本）
	Refs      []Ref
}

// Container 是完整离线容器：头 + A 区（域、字典代）+ B 区（块、引用）。
type Container struct {
	Hdr      Header
	Domains  []Domain
	DictGens []DictGen
	Blocks   []Block
}

// ---- 定宽编码原语：全部大端，变长项带 uint16 长度前缀 ----

func putU8(b *bytes.Buffer, v uint8) { b.WriteByte(v) }
func putU16(b *bytes.Buffer, v uint16) {
	var t [2]byte
	binary.BigEndian.PutUint16(t[:], v)
	b.Write(t[:])
}
func putU32(b *bytes.Buffer, v uint32) {
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], v)
	b.Write(t[:])
}
func putU64(b *bytes.Buffer, v uint64) {
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], v)
	b.Write(t[:])
}

func putFixedString(b *bytes.Buffer, s string, width int) {
	var raw []byte
	if len(s) > width {
		raw = []byte(s[:width])
	} else {
		raw = make([]byte, width)
		copy(raw, s)
	}
	b.Write(raw)
}

// putLPString 写“长度前缀 + 内容”，使记录长度自描述、可离线定界。
func putLPString(b *bytes.Buffer, s string) {
	putU16(b, uint16(len(s)))
	b.WriteString(s)
}

// EncodeHeader 仅编码 Digest 之前的定宽头字段（不含 Reserved/Digest 本身），
// 用于计算 HeaderLen。
func EncodeHeaderCore(h Header) []byte {
	var b bytes.Buffer
	putFixedString(&b, h.Magic, 8)
	putU16(&b, h.Version)
	// HeaderLen 占位先写 0，调用方回填。
	putU32(&b, h.HeaderLen)
	putU64(&b, h.DataSpan)
	putU64(&b, h.TotalCapacity)
	putU64(&b, h.ZoneALen)
	putU64(&b, h.ZoneBLen)
	putU32(&b, h.DomainCount)
	putU32(&b, h.DictGenCount)
	putU32(&b, h.BlockCount)
	return b.Bytes()
}

// EncodeHeader 输出完整定宽头（含 32 字节摘要与 16 字节保留区）。
func EncodeHeader(h Header) []byte {
	var b bytes.Buffer
	b.Write(EncodeHeaderCore(h))
	digest := h.Digest
	if digest == nil {
		digest = make([]byte, 32)
	}
	b.Write(digest)
	b.Write(h.Reserved[:])
	return b.Bytes()
}

// EncodeZoneA 规范编码 A 区：先全部域记录，再全部字典代记录（含条目）。
// 排序完全按切片给定顺序，因此任何合规解码都重建相同字节序列。
func EncodeZoneA(domains []Domain, gens []DictGen) []byte {
	var b bytes.Buffer
	for _, d := range domains {
		putU16(&b, RecDomain)
		putU32(&b, d.ZoneOrd)
		putU8(&b, d.Kind)
		putLPString(&b, d.DomainID)
		putLPString(&b, d.BindingURI)
	}
	for _, g := range gens {
		putU16(&b, RecDict)
		putU32(&b, g.RecordOrd)
		putU32(&b, g.DictID)
		putU32(&b, g.Gen)
		putU8(&b, g.SourceZone)
		putLPString(&b, g.DomainID)
		putU32(&b, uint32(len(g.Entries)))
		for _, e := range g.Entries {
			putLPString(&b, e.Name)
			putLPString(&b, e.Bind)
		}
	}
	return b.Bytes()
}

// EncodeZoneB 规范编码 B 区：逐块、逐引用记录。
func EncodeZoneB(blocks []Block) []byte {
	var b bytes.Buffer
	for _, blk := range blocks {
		putLPString(&b, blk.BlockID)
		putU64(&b, blk.Offset)
		putU64(&b, blk.Length)
		putU64(&b, blk.Capacity)
		putU32(&b, blk.PinDictID)
		putU32(&b, blk.PinGen)
		putLPString(&b, blk.DomainID)
		putU32(&b, uint32(len(blk.Refs)))
		for _, r := range blk.Refs {
			putLPString(&b, r.EntryName)
			putLPString(&b, r.ExpectBind)
		}
	}
	return b.Bytes()
}

// TwoZoneDigest 计算“两个区、一个摘要”：对 A、B 规范字节分别加域标记后
// 合并送入同一个 SHA-256，杜绝跨区拼接碰撞。
func TwoZoneDigest(zoneA, zoneB []byte) []byte {
	h := sha256.New()
	h.Write([]byte(DigestInputVersion))
	var mark [1]byte
	mark[0] = 'A'
	h.Write(mark[:])
	var lbuf [8]byte
	binary.BigEndian.PutUint64(lbuf[:], uint64(len(zoneA)))
	h.Write(lbuf[:])
	h.Write(zoneA)
	mark[0] = 'B'
	h.Write(mark[:])
	binary.BigEndian.PutUint64(lbuf[:], uint64(len(zoneB)))
	h.Write(lbuf[:])
	h.Write(zoneB)
	return h.Sum(nil)
}

// Seal 回填所有自描述长度字段并计算单一摘要，使容器成为可离线验证的字节流。
func (c *Container) Seal() {
	zoneA := EncodeZoneA(c.Domains, c.DictGens)
	zoneB := EncodeZoneB(c.Blocks)

	var dataSpan, totalCap uint64
	for _, blk := range c.Blocks {
		if end := blk.Offset + blk.Length; end > dataSpan {
			dataSpan = end
		}
		totalCap += blk.Capacity
	}

	c.Hdr.Magic = MagicOFMC
	c.Hdr.Version = VersionOFMC
	c.Hdr.DataSpan = dataSpan
	c.Hdr.TotalCapacity = totalCap
	c.Hdr.ZoneALen = uint64(len(zoneA))
	c.Hdr.ZoneBLen = uint64(len(zoneB))
	c.Hdr.DomainCount = uint32(len(c.Domains))
	c.Hdr.DictGenCount = uint32(len(c.DictGens))
	c.Hdr.BlockCount = uint32(len(c.Blocks))

	core := EncodeHeaderCore(c.Hdr)
	// 完整头 = core + 32 字节摘要 + 16 字节保留区。
	c.Hdr.HeaderLen = uint32(len(core) + 32 + 16)
	c.Hdr.Digest = TwoZoneDigest(zoneA, zoneB)
}

// FlatDictRecord 是展平后的字典流记录（域记录与字典代记录统一编号），
// 用于定义“最小字典前缀”的可重复重放单位。
type FlatDictRecord struct {
	Index    uint32 // 从 1 开始的展平序号
	Kind     uint16
	DomainID string
	DictID   uint32 // 域记录为 0
	Gen      uint32 // 域记录为 0
	EntryN   int    // 域记录为 0
}

// FlattenDictionary 按 A 区规范顺序展平：域记录在前，字典代记录随后。
func FlattenDictionary(c *Container) []FlatDictRecord {
	out := make([]FlatDictRecord, 0, len(c.Domains)+len(c.DictGens))
	idx := uint32(0)
	for _, d := range c.Domains {
		idx++
		out = append(out, FlatDictRecord{Index: idx, Kind: RecDomain, DomainID: d.DomainID})
	}
	for _, g := range c.DictGens {
		idx++
		out = append(out, FlatDictRecord{
			Index: idx, Kind: RecDict, DomainID: g.DomainID,
			DictID: g.DictID, Gen: g.Gen, EntryN: len(g.Entries),
		})
	}
	return out
}

// fakeBind 是虚构绑定的确定性替身：不连接任何真实 KMS，仅用 SHA-256 把
// （域, 字典, 代, 条目名）四元组压成 hex 摘要。同名条目只要四元组不同，
// 绑定就不同，这正是“同名地址但绑定不相同”的判定基础。
func fakeBind(domainID string, dictID uint32, gen uint32, entryName string) string {
	var b bytes.Buffer
	putLPString(&b, domainID)
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], dictID)
	b.Write(t[:])
	binary.BigEndian.PutUint32(t[:], gen)
	b.Write(t[:])
	putLPString(&b, entryName)
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:])
}
