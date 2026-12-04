# 单卷块搬移 API（FastAPI + SQLite）

卷管理服务：把一个虚拟磁盘卷建模为固定 **4 KiB** 块的线性数组，块地址（LBA）从 0 开始。
分配状态与块内容都保存在 SQLite 中，支持区间空洞/已分配块查询，以及两段可重叠的区间搬移。

## 1. 数据模型与语义

- 表 `blocks(lba INTEGER PRIMARY KEY, data BLOB NOT NULL)`：**有行 = 已分配，无行 = 空洞（hole）**。
- 写入一个**全零块也会保留行**，因此全零块算作已分配，不是空洞。
- 卷容量由环境变量 `VOLUME_BLOCKS`（块数）决定，默认 1024 块（4 MiB）。
- 搬移 `POST /blocks/move` 的保证：
  1. **占用前置条件**：目标区间落在源区间之外的 LBA 必须全部是空洞，否则返回 `409` 且状态不变；重叠区内已占用是允许的。
  2. **同一份快照**：占用判断与读取源数据基于同一事务、同一份卷状态（`BEGIN IMMEDIATE` 后一次性读取快照）。
  3. **搬移结果**：目标区间逐块保留搬移前源区间的内容与空洞；源区间在目标区间之外的部分全部腾空为空洞。
  4. **原子性**：整个搬移在单个 SQLite 事务内完成，失败回滚——内容和分配状态保持原样。任何区间读取只能看到搬移前或搬移后的完整状态。
  5. **`rewritten_blocks`**：只统计正文（payload）被真正物理重写到已存在目标行的块；仅通过改地址映射（`UPDATE lba`）完成搬移的块不计入。

### 重叠搬移的实现要点

搬移在事务内分四个阶段，全部依据事务开始时的快照分类，因此与方向（向前/向后）无关：

| 类别 | 判定（快照） | 动作 | 计入 rewritten？ |
| --- | --- | --- | --- |
| 重写 rewrite | 源 LBA 有行 **且** 目标 LBA 有行（只可能出现在重叠区） | `UPSERT` 写入源正文 | 是 |
| 映射搬移 relocation | 源 LBA 有行、目标 LBA 无行 | `UPDATE blocks SET lba=目标`（仅改地址） | 否 |
| 空洞随迁 hole | 源 LBA 无行 | 确保目标 LBA 为空洞（必要时删行） | 否 |
| 源区腾空 | 属于源但不属于目标的 LBA | 删行 | 否 |

relocation 的目标在快照中无行；事务内已证明该类 `(源,目标)` 互不冲突，因此不会触发主键冲突。

## 2. 取证：Merkle 根摘要与单块证明

虚机迁盘后，验收程序可用迁移前保存的卷摘要（Merkle 根）核对抽查的块。

### 哈希构造（`sha256-merkle-v1`）

```
空洞叶子   = SHA256(0x00)
数据叶子   = SHA256(0x01 || 块正文 4096 字节)
内部节点   = SHA256(0x02 || 左子哈希 || 右子哈希)
卷摘要     = SHA256("volume-digest-v1" || u64be(卷块数) || u64be(块大小) || Merkle 根)
```

- 叶子是 `2^ceil(log2(卷块数))` 个块槽（容量之外按空洞叶子补齐），**块地址由叶子在树中的位置绑定**，
  **卷容量与块大小混入最终摘要绑定**——容量不同、内容相同的卷摘要不同。
- **写过**的全零块是数据叶子（`0x01 || 4096 个 0x00`），空洞是常量叶子，二者哈希不同，
  因此证明可以区分"空洞"与"写入过的全零块"。
- **稀疏**：全空洞子树的哈希按高度预计算（`Z[h] = SHA256(0x02 || Z[h-1] || Z[h-1])`），
  生成摘要或证明只访问已分配块，**绝不逐块枚举空洞**；复杂度 O(已分配块数 × 树高)。

### 一致性保证

- 摘要与证明都在**独立的 WAL 快照连接**上、单个只读事务内完成：看到的是**同一份已提交**的卷状态。
- 取证期间写块、释放、搬移照常进行（WAL 读写不互斥）；**回滚的改动从未提交，不影响摘要**。
- 请求证明时必须传入**预期根**（迁移前保存的摘要）与块地址：根不符返回 `409`（响应里带当前根），
  相符才返回块正文（base64）或空洞标记及 Merkle 路径。

### 证明响应示例

```json
{
  "algorithm": "sha256-merkle-v1",
  "lba": 5,
  "state": "allocated",                  // 或 "hole"（此时无 data_base64 字段）
  "data_base64": "AAAA...",
  "leaf_hash": "…",
  "proof": [ {"position": "left", "hash": "…"}, … ],   // 自叶子向根，position 为兄弟所在侧
  "merkle_root": "…",
  "root": "…",                            // 与传入的 expected_root 相同
  "volume_blocks": 1024,
  "block_size": 4096,
  "tree_height": 10
}
```

### 离线核验

`scripts/verify_proof.py` 只依赖 Python 标准库，按**预期根和块地址**离线核验证明 JSON：
重算叶子哈希（空洞标记或块正文）、沿路径重算 Merkle 根、混入卷容量与块大小得到摘要，
与预期根比对。退出码 0 = 通过，1 = 不符，2 = 输入错误。

```bash
ROOT=$(curl -s http://localhost:8000/volume/digest | python3 -c 'import sys,json;print(json.load(sys.stdin)["root"])')
curl -s "http://localhost:8000/blocks/5/proof?expected_root=$ROOT" > proof5.json
python3 scripts/verify_proof.py --root "$ROOT" --lba 5 --proof proof5.json
# OK: lba=5 state=allocated root=40b2… (tree height 10)
```

## 3. API 一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/health` | 健康检查 |
| GET | `/volume/stats` | 卷容量、已分配/空洞块数 |
| GET | `/blocks/{lba}` | 读块，返回 `application/octet-stream`（4 KiB）；空洞返回 `404` |
| PUT | `/blocks/{lba}` | 写块，请求体必须恰好 4096 字节，否则 `422`（全零块同样分配） |
| DELETE | `/blocks/{lba}` | 释放块为空洞 |
| GET | `/ranges?start=&count=` | 查询区间内的已分配块、空洞（同时给出 LBA 列表与合并后的连续区段 extents） |
| POST | `/blocks/move` | 搬移，请求体 `{"source":int,"destination":int,"count":int}` |
| GET | `/volume/digest` | 已提交卷状态的 SHA-256 Merkle 根摘要（绑定容量与块地址） |
| GET | `/blocks/{lba}/proof?expected_root=<hex>` | 单块证明：根不符返回 `409`；相符返回块正文（base64）或空洞标记及 Merkle 路径 |

搬移响应示例：

```json
{ "source": 0, "destination": 2, "moved_blocks": 4, "rewritten_blocks": 1 }
```

目标被占用时的 `409` 响应：

```json
{
  "error": "destination range is occupied outside the source range",
  "detail": { "occupied_lbas": [20], "allocated_extents": [{"start": 20, "end": 20}] }
}
```

交互式文档：服务启动后访问 `http://localhost:8000/docs`（Swagger UI）。

## 3. 用 Docker Compose 启动

```bash
docker compose up --build
# 服务监听 http://localhost:8000，SQLite 文件在命名卷 volume-data 的 /data/volume.db
```

停止与清理：

```bash
docker compose down          # 保留数据卷
docker compose down -v       # 同时删除数据卷
```

不使用 Docker 的本地启动方式：

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
VOLUME_DB_PATH=./data/volume.db .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## 4. 可执行 API 示例

脚本会先清理 LBA 0..20（可重复执行），依次演示：写块（含全零块）、读空洞 404、区间查询、
**重叠搬移**、源区腾空验证、**目标被占用返回 409 且状态不变**、释放后重试成功、卷统计，
以及取证流程：**取卷摘要 → 全零块与空洞的单块证明 → 离线核验脚本核验 → 错误根 409 →
写入后旧根被拒、新根核验通过**。

```bash
./scripts/api_examples.sh
# 或自定义地址：
BASE_URL=http://127.0.0.1:8000 ./scripts/api_examples.sh
```

## 5. 测试

```bash
.venv/bin/pip install pytest httpx   # 仅测试需要
.venv/bin/python -m pytest -q
```

- `tests/test_storage.py`：块语义、全零块占用、区段合并、前后向重叠搬移、相同区间、映射链、
  目标占用拒绝、失败原子性、快照一致性。
- `tests/test_api.py`：全部 HTTP 端点、状态码（404 空洞 / 409 占用与根不符 / 422 校验）。
- `tests/test_concurrency.py`：4 个搬移线程与 3 个读取线程并发，校验区间始终被
  “已分配 + 空洞”恰好划分一次、已分配块始终可读且长度为 4 KiB、全局分配总数不变。
- `tests/test_merkle.py`：稀疏摘要与逐块朴素实现比对、空洞与全零块区分、容量与地址绑定、
  旧根/错根拒绝、失败搬移回滚不影响摘要、**不逐块枚举空洞**（哈希调用计数）、
  取证与写/释放/搬移交错时所有成功证明均可离线核验。

## 6. 目录结构

```
app/
  main.py        # FastAPI 路由与请求模型
  storage.py     # SQLite 存储、区间查询、事务化搬移、快照连接上的摘要/证明
  merkle.py      # SHA-256 Merkle 树（域分离、全空洞子树预计算、稀疏根与路径）
tests/           # pytest 测试套件
scripts/
  api_examples.sh# 可执行端到端示例（curl）
  verify_proof.py# 按预期根和块地址离线核验单块证明（仅标准库）
Dockerfile
docker-compose.yml
requirements.txt
```
