# 合成容器供应链的字段压缩隔离验收

题面见 task/PROMPT.txt。仓库附虚构数据和输入检查。

本仓库用 Windows Go 实现一个**元数据级**验证器，完整模拟定长离线容器的
子块位置、字典版本（代）、可跳过空块与容量，并强制执行“受限块不得引用
公开域同名条目”的禁止共享边。设计与收敛性论证见 [DESIGN.md](DESIGN.md)。

## 代码地图

- `types.go`：域、版本化字典条目、子块、容器；
- `layout.go`：定长槽位位置、空块占槽、容量断点；
- `dictionary.go`：按 `(域,代,名)` 绑定的版本化字典，禁止同键冲突；
- `decode.go`：逐记录参考解码模型，产出边与违规（含 forbidden-share）；
- `minimal.go`：结果指纹与“可重复验证的最小字典前缀”；
- `sample.go`：确定性长样本、局部替换与实际重查块数统计；
- `demo.go` / `fixture.go`：演示场景与发布 fixture 的适配；
- `cmd/validator`：命令行（文本 / JSON / 文件模式，带退出码）；
- `validator_test.go`：覆盖全部要求场景的测试矩阵。

## 快速运行

```powershell
go test ./...
go run ./cmd/validator
go run ./cmd/validator -file fixture.json
```

所有输入标识均为虚构，不包含真实供应链数据。
