# OFMC 离线容器元数据级验证参考模型

题面见 `task/PROMPT.txt`。本仓库用 Windows Go 实现一个**完全虚构**的离线
“自定长”容器 **OFMC（Offline Fixed-width Manifest Container）** 的元数据级
验证器，并用逐记录的小参考模型与长样本覆盖题面全部边界。

> 数据声明：所有魔数、域名（`alpha-pub` / `zeta-restr` / `p` / `q`）、字典 ID
> （10/20/31/32）、块号（`BLK-5xx` / `BLK-Lxxx`）、条目名（`k-*` / `x`）均为
> 虚构标识，不对应任何真实系统、租户或密钥管理服务。绑定由纯函数 `fakeBind`
> 用 SHA-256 确定性生成，不发起任何网络或 KMS 调用。

## 1. 容器格式（自定长 = 定宽字段 + 长度前缀）

容器字节流由三部分组成，全部大端编码：

| 部分 | 内容 | 定界方式 |
|---|---|---|
| 定宽容器头 `Header` | 魔数、版本、`HeaderLen`、`DataSpan`、`TotalCapacity`、两区长度、记录计数、**单一 32 字节摘要**、保留区 | 固定偏移 |
| A 区 | 域记录 + 字典代记录（含条目） | 记录类型 tag + `uint16` 长度前缀 |
| B 区 | 子块记录 + 逐引用记录 | 长度前缀 + 记录内计数 |

变长字符串一律写 `uint16` 长度前缀（`putLPString`），因此离线扫描器无需外部
schema 或分隔符即可逐记录定位边界，这就是“自定长”的含义。

### 两个区、一个摘要

`TwoZoneDigest` 只在容器头保存**一个** SHA-256。输入为
`命名空间 || 'A' || len(A) || A || 'B' || len(B) || B`：

- 域标记 `'A'/'B'` 与长度前缀杜绝把两区内容交换或拼接后撞出同一摘要；
- `TestTwoZonesOneDigest` 断言 `digest(A,B) != digest(B,A)`；
- 篡改 B 区而不重新 `Seal()` 必然得到 `DIGEST_MISMATCH`（见演示第 [3] 节）。

## 2. 参考模型如何模拟四个维度

`Validate()`（`validator.go`）逐记录、无随机数、无 map 迭代驱动的顺序依赖：

1. **子块位置**：按 `(Offset, Offset+Length)` 闭开区间两两检测
   `POSITION_OVERLAP`，并以最大末端核对容器头 `DataSpan`（`POSITION_SPAN`）。
2. **字典版本（代）**：每个块用 `(PinDictID, PinGen)` 钉住一个不可变字典代；
   同一 `DictID` 血缘上 `PinGen` 只许不下降，回退即 `DICT_GEN_REGRESSION`。
3. **允许跳过的空块**：`Length==0` 的块不参与重叠、不携带引用（携带则
   `EMPTY_BLOCK_REFS`），但它钉住的代**仍计入血缘位置**，因此“空块之后字典代
   移动”被精确模拟（`BuildGenRegressionVariant` 验证回退会被抓）。
4. **容量**：`Length > Capacity` 即 `CAPACITY_EXCEEDED`；满载块
   （`Length==Capacity`）合规，构成“容量断点前后”。

### 禁止共享的边与同名异绑定

每条引用生成一条 `Edge{块域 -> 字典代域}`。当 `块.DomainID != 字典代.DomainID`
时该边 `Legal=false`，错误码固定为 `CROSS_DOMAIN_REUSE`——这正是题面禁止的
“受限块引用另一公开域的同名条目”。

条目按**名字地址**在块所钉代内解析，再比对绑定。`fakeBind(域, 字典, 代, 名)`
使同名条目只要四元组不同绑定就不同：公开域与受限域的 `k-x` 绑定必然不等
（演示第 [4] 节），所以名字地址**不可跨域合并**，绑定不符报 `BIND_MISMATCH`。

## 3. 为何所有合规解码都恢复同一条禁止共享的边

这是一个确定性论证，而不是经验观察：

1. **规范字节唯一**：A、B 区的编码函数对同一逻辑结构只产生一种字节序列
   （固定字段宽度、固定长度前缀、固定记录顺序），摘要也随之唯一。
2. **解析无选择分支**：记录边界由长度前缀显式给出，扫描器不存在“猜测分隔符”
   的歧义；域、字典代、块都按切片给定序号读取。
3. **判定是纯函数**：一条边合法与否只取决于 `块域 == 字典代域` 这一布尔式，
   与遍历顺序、并发、时间或环境无关；`Edge` 再按
   `(BlockID, EntryName, DictID, Gen)` 稳定排序，`Finding` 按确定性 `Seq` 排序。
4. **错误码封闭**：验证器只输出一组常量错误码，没有自由文本路径影响结论。

因此任何合规解码（不同实现、不同时间、重复运行）对同一容器都会重建相同的
边集合，并把同一条 `(BLK-505, k-x, 字典10代2, R→P)` 判为唯一的禁止共享边。
`TestDeterministicRecovery` 对两次 `Validate()` 的 Finding 与 Edge 逐字段比对
相等，作为该性质的可执行证据。

## 4. 第一处错误重用与可重复验证的最小字典前缀

- 小参考模型中**第一处语义错误**固定为
  `CROSS_DOMAIN_REUSE @ BLK-505`（`FirstSemanticError()`）。
- `FlattenDictionary` 把 A 区展平为统一编号记录流：先 2 条域记录，再 4 条
  字典代记录，共 6 条。
- `MinimalDictPrefix` 从 `k=1` 起对前缀做 `Truncate → Seal → Validate` 独立
  重放，返回能再次产生**同一错误码与同一块**的最小 `k`。本模型答案 **k=6**：
  前缀必须包含公开域字典 10 的代 2（被 BLK-505 钉住），否则只能得到
  `DICT_PIN_UNKNOWN`，无法判定跨域重用。`k-1` 的负向行为也有测试锁定。

## 5. 场景与题面要求对照

| 题面要求 | 构造器 / 测试 | 演示节 |
|---|---|---|
| 空块后字典代移动 | `BuildSmallReference`（BLK-502 空、BLK-503 进代2）、`BuildGenRegressionVariant` | [1][6] |
| 两个区一个摘要 | `TwoZoneDigest`、`BuildDigestTamper` | [1][3] |
| 同名地址但绑定不相同 | 两域各自的 `k-x`，`fakeBind` 四元组不同 | [4] |
| 容量断点前后 | BLK-506 满载 / BLK-507 超 1 字节 | [1][5] |
| 第一处错误重用 | BLK-505 受限块钉公开域字典代2 | [1][2] |
| 最小可重复字典前缀 | `MinimalDictPrefix` → k=6 | [2] |
| 长样本局部替换、实际重查块数 | `BuildLongSample`(120 块) + `RunEntryRecheck` | [8] |
| 已发布 fixture 两案 | `BuildFromFixture` 适配 `reference`/`boundary` | [7] |

### 长样本局部替换实验

120 个确定性块（含 8 个可跳过空块）基线全量扫描 120 块且合规。仅替换公开域
字典 10 代 1 中 `k-a` 这一个条目的绑定后：

- 元数据层仍逐块扫描 120 块（位置/容量/摘要等检查无法跳过）；
- 但**真正需要重新解析该条目的块数 = 6**（恰好是钉住 dict10/gen1 且引用
  `k-a` 的块：BLK-L001/003/005/007/009/011）；
- 替换后 `BIND_MISMATCH` 诊断数也是 6，与重查块数严格相等，证明其它块未被
  误伤。这区分了“容器级全量校验”与“条目级增量重查”两个不同的计数口径。

## 6. 在 Windows 上运行

```powershell
go version            # 开发环境 go1.27.4 windows/amd64，go.mod 声明 go 1.22
go vet ./...          # 静态检查
go test ./... -v      # 11 个测试，含已发布 fixture 输入检查
go run ./cmd/ofmc     # 打印本 README 第 5 节对应的全部演示
go build -o ofmc.exe ./cmd/ofmc   # 产出 Windows 可执行文件
```

## 7. 文件结构

| 文件 | 职责 |
|---|---|
| `container.go` | 类型、定宽/长度前缀编码、两区一摘要、`Seal`、`fakeBind` |
| `validator.go` | 逐记录 `Validate`、错误码、`Edge`/`Finding`、`Truncate`、`MinimalDictPrefix` |
| `samples.go` | 小参考模型、各变异体、fixture 适配、120 块长样本与重查统计 |
| `demo.go` | `RunDemo` 演示编排 |
| `cmd/ofmc/main.go` | 命令行入口 |
| `validator_test.go` | 覆盖四类边界、前缀重放、变异重查、确定性、位置重叠 |
| `fixture_test.go` | 仓库自带的已发布 `fixture.json` 输入检查（保持不变并通过） |
