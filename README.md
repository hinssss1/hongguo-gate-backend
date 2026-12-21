# 红果激活码后台（轻量部署项目）

单文件 Python 服务（标准库 + SQLite，零第三方依赖）。激活码只认数据库中真实存在且未使用过的码，**每个激活码只能成功核销一次**。

管理后台使用**账号密码登录**：密码以 PBKDF2-SHA256 哈希保存/校验，登录后发放 `HttpOnly; SameSite=Strict; Path=/admin` 会话 Cookie（HTTPS 下自动加 `Secure`），表单带 CSRF 校验，同一 IP 登录失败 5 次锁定 5 分钟，支持退出登录；管理地址中不出现任何明文令牌。

## 目录结构

```
backend/
├── app.py                     # 服务端（HTTP API + 登录管理页 + CLI）
├── test_api.py                # 集成自测（临时数据库，可直接运行）
├── Dockerfile
├── docker-compose.yml
├── .env.example               # 环境变量示例（复制为 .env）
└── deploy/
    ├── hongguo-gate.service   # systemd 服务示例
    └── Caddyfile.example      # Caddy HTTPS 反代示例
```

## 准备工作：生成管理员密码哈希

```bash
cd backend
python3 app.py hash-password
# 按提示输入两遍密码（不回显），输出一行：
# HG_ADMIN_PASSWORD_HASH=pbkdf2_sha256$240000$...
```

非交互方式（例如写入环境变量）：`printf '%s\n' '你的密码' | python3 app.py hash-password`。
也可以临时用 `HG_ADMIN_PASSWORD` 明文环境变量（启动时在内存中哈希），但正式部署推荐上面的哈希方式。未配置密码哈希/明文密码时，管理页自动关闭（`/admin` 返回 404），仅激活接口和 CLI 可用。

## 方式一：直接运行（最快）

需要 Python 3.8+（服务器自带 python3 即可），无需安装任何依赖：

```bash
cd backend
export HG_ADMIN_USER=admin
export HG_ADMIN_PASSWORD_HASH='pbkdf2_sha256$240000$...'   # 换成上一步生成的值
python3 app.py serve --host 0.0.0.0 --port 8787
```

另开终端发码或查看（默认数据库在 `backend/data/codes.db`）：

```bash
python3 app.py add --count 10 --note "第一批"
python3 app.py list
python3 app.py stats
```

启动后：

- 验证接口：`POST http://<服务器>:8787/api/activate`
- 健康检查：`GET http://<服务器>:8787/healthz`
- 管理后台：`http://<服务器>:8787/admin` → 自动跳转到 `/admin/login` → 登录后生成激活码、查看已用/未用状态与设备 ID

## 方式二：Docker Compose（推荐长期运行）

```bash
cd backend
cp .env.example .env
# 生成密码哈希并粘贴到 .env 的 HG_ADMIN_PASSWORD_HASH=
docker compose run --rm hongguo-gate python app.py hash-password
# 或在本机（需要 Python）执行 python3 app.py hash-password
docker compose up -d --build
docker compose logs -f
```

数据落在宿主机 `backend/data/codes.db`（容器内 `/data`）。在容器内发码：

```bash
docker compose exec hongguo-gate python app.py add --count 10 --note "第一批"
docker compose exec hongguo-gate python app.py list
```

## 方式三：systemd（不用 Docker）

```bash
sudo mkdir -p /opt/hongguo-gate/data
sudo cp app.py /opt/hongguo-gate/
sudo chown -R www-data:www-data /opt/hongguo-gate
sudo cp deploy/hongguo-gate.service /etc/systemd/system/
# 创建仅 root/www-data 可读的管理员配置
sudo bash -c "printf 'HG_ADMIN_USER=admin\nHG_ADMIN_PASSWORD_HASH=替换为生成的哈希\n' > /opt/hongguo-gate/admin.env"
sudo chmod 600 /opt/hongguo-gate/admin.env && sudo chown www-data:www-data /opt/hongguo-gate/admin.env
sudo systemctl daemon-reload
sudo systemctl enable --now hongguo-gate
```

## 配置项

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `HG_HOST` | `0.0.0.0` | 监听地址（放在反代后面建议 `127.0.0.1`） |
| `HG_PORT` | `8787` | 监听端口 |
| `HG_DB` | `backend/data/codes.db` | SQLite 数据库路径 |
| `HG_ADMIN_USER` | `admin` | 管理后台用户名 |
| `HG_ADMIN_PASSWORD_HASH` | 空（关闭管理后台） | `python app.py hash-password` 生成的管理员密码哈希 |
| `HG_ADMIN_PASSWORD` | 空 | 明文备用项，启动时在内存中哈希；未设置上面的哈希时生效 |
| `HG_SESSION_TTL` | `28800` | 管理会话有效秒数（默认 8 小时） |
| `HG_RATE_LIMIT` | `30` | 每个 IP 时间窗内最多激活请求数 |
| `HG_RATE_WINDOW` | `60` | 激活限流时间窗（秒） |
| `HG_TRUST_PROXY` | 空 | 设为 `1` 时从 `X-Forwarded-For` 取真实 IP（在反代后开启） |

## 管理后台说明

- 访问 `/admin` 未登录会 303 跳转到 `/admin/login`；登录成功种下 `hg_admin_session` Cookie，退出登录或重启服务后会话失效（会话保存在内存中）。
- 登录失败 5 次（同一 IP，5 分钟窗口）后返回 429，暂时锁定。
- 生成激活码、退出登录都是 POST 表单，均带 CSRF 隐藏字段校验。
- TLS 终止在反代时，确保反代传入 `X-Forwarded-Proto: https`，Cookie 会自动带 `Secure` 标记。

## 接口协议（已与 APK 对齐）

`POST /api/<slug>/activate`（每个 App 用自己的项目 slug；旧地址 `POST /api/activate` 等价于 `/api/hongguo/activate`）

```json
{"code": "MY-XXXX-XXXX", "device_id": "..."}
```

返回（HTTP 200，业务结果）：

```json
{"ok": true, "message": "激活成功", "token": "..."}
{"ok": false, "message": "激活码不存在"}
{"ok": false, "message": "该激活码已被使用"}
{"ok": false, "message": "激活码格式不正确"}
```

项目不存在时 HTTP 404 `{"ok": false, "message": "项目不存在"}`；项目被停用时 HTTP 403 `{"ok": false, "message": "该项目已停用"}`。
限流时 HTTP 429：`{"ok": false, "message": "请求过于频繁，请稍后再试"}`。

`POST /api/<slug>/verify`（联网复核，只读不消耗；旧地址 `POST /api/verify` 等价于 `/api/hongguo/verify`）

```json
{"code": "MY-XXXX-XXXX", "device_id": "...", "token": "激活时返回的 token"}
```

返回（HTTP 200，业务结果）：

```json
{"ok": true, "message": "有效"}
{"ok": false, "message": "激活码不存在"}          // 未激活、被作废
{"ok": false, "message": "该激活码尚未激活"}       // 未核销，或已被后台“解绑”
{"ok": false, "message": "该激活码已绑定其他设备"} // 设备号不匹配
{"ok": false, "message": "激活凭证无效"}           // token 不匹配
```

校验接口让客户端每次启动都能联网确认：后台「解绑」或「作废」后，旧设备下次复核立即失败（见下文「联网复核」一节）。

## 启用 HTTPS（强烈建议）

管理登录与激活请求都应通过 HTTPS 传输，生产环境请用域名 + HTTPS，例如 Caddy（自动申请证书）：

```
gate.example.com {
    reverse_proxy 127.0.0.1:8787 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto https
    }
}
```

同时给服务加 `HG_TRUST_PROXY=1`，客户端 APK 用 `https://gate.example.com/api/activate` 作为验证地址重新打包（在 APK 构建端把该地址作为参数传给打包脚本即可）。

Nginx 反代要点：

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

## 自测

```bash
cd backend
python3 test_api.py
```

覆盖：健康检查、管理后台未登录重定向、登录失败拒绝、会话 Cookie 标志、CSRF 校验、登录后发码、退出登录使旧会话失效、登录失败限速、未配置密码时关闭管理后台、正确激活、重复使用拒绝、不存在码拒绝、格式错拒绝、8 线程并发抢同一码仅 1 次成功、统计。

## 安全提醒

- 管理后台务必通过 HTTPS 访问；直接暴露 HTTP 时账号密码在网络上是明文传输。
- 定期备份 `data/codes.db`；删除数据库等于清空全部激活码。
- 每个激活码只能成功使用一次；用户清数据/重装后需要新码。
- 后台日志不打印完整激活码（中间用 `***` 遮蔽），也不打印密码。

## Moonbase 线上部署版（2026-12-21 更新，与仓库版的差异）

线上运行在 Moonbase 免费档（https://hongguo-gate.moonbase.host），不是仓库里的单文件版，部署时做过以下改造，新增功能请注意兼容：

- **框架**：Moonbase 的 Python 只支持 Flask/Django/FastAPI，不支持自定义 `python main.py`，所以加了 Flask 包装层（`app.py` 为入口，核心逻辑在 `gate.py`），依赖见 `requirements.txt`（Flask + gunicorn + psycopg；psycopg 仅为旧 PostgreSQL 回退保留）。
- **存储（2026-12-21 已迁 Turso）**：激活码与管理会话存在 Turso 免费数据库（新加坡，`libsql://hins-hins11.aws-ap-southeast-1.turso.io`），与 Moonbase 服务器分离——服务器没了数据还在，换个地方部署、填上 Turso 连接即可接着用。实现为 `tursostore.py`（纯标准库 `urllib` 调 Turso HTTP pipeline API，零新增依赖），接口与旧 `pgstore.py` 一致。原 PostgreSQL 中 4 个已使用码已全部导入 Turso。
- **存储选择顺序**：`TURSO_AUTH_TOKEN` 与 `TURSO_DATABASE_URL` 都设置时优先 Turso；否则有 `DATABASE_URL` 用 Moonbase PostgreSQL；都没有才回退本地 SQLite（仅本地开发，Moonbase 上是临时的）。注意：切换存储前旧库里的码不会自动迁移，换存储要先导出导入。
- **建表方式**：Turso 下应用启动时 `init_db` 执行 `CREATE TABLE IF NOT EXISTS`（`codes` + `admin_sessions` + 索引），新增表加进 `tursostore.init_db` 即可。旧 PostgreSQL 路径仍走 `moonbase.json` 的 migrate 钩子（`migrate.py`），运行时无 CREATE 权限。
- **会话持久化**：管理会话存在当前存储的 `admin_sessions` 表（只存 Cookie 的 SHA-256 哈希），解决多 worker/重启后“刷新就退出登录”；Cookie 为 HttpOnly+Secure+SameSite=Lax、Path=/admin、8 小时，CSRF 与登录限速保留。
- **健康检查**：`/healthz` 返回 `storage` 字段，线上应为 `turso`；若变成 `postgres`/`sqlite` 说明 Turso 环境变量丢了，先查后台设置再发码。
- **保活**：Moonbase 免费档闲置约 30 分钟休眠，外部每 9 分钟 ping `https://hongguo-gate.moonbase.host/__moonbase__/wake` 保活（光 ping `/healthz` 唤不醒，必须调 wake 接口）。
- **环境变量**（Moonbase 后台设置）：`HG_ADMIN_USER=admin`、`HG_ADMIN_PASSWORD_HASH`（必填）、`HG_TRUST_PROXY=1`、`TURSO_DATABASE_URL`、`TURSO_AUTH_TOKEN`（必填，勿提交到仓库）；`DATABASE_URL` 等由 Moonbase 注入，不要自己设。旧的 `HG_ADMIN_TOKEN` 已作废。

仓库版（单文件 + SQLite）与线上版（Flask + Turso）接口协议一致：`POST /api/activate`、`/admin`、`/healthz`。

## 多项目支持（2026-12-22 更新）

一套后台给多个 App 发码，项目保存在 `projects` 表，不写死在代码里：

| slug | 名称 | 码前缀 | 说明 |
| --- | --- | --- | --- |
| `hongguo` | 红果 | `HG` | 老项目，老码与旧地址 `/api/activate` 都归它 |
| `meiyou` | 美柚 | `MY` | 美柚版 APK 用 `/api/meiyou/activate` |
| `llk` | 连连看 | `LLK` | 咪兔QQ连连看助手启动器用 `/api/llk/activate` + `/api/llk/verify` |
| 其它 | 后台新建 | 2~4 位大写字母/数字 | 不重复前缀，盐随机生成 |

- 激活码格式 `<前缀>-XXXX-XXXX`，校验和按「前缀 + 码体 + 该项目的盐」计算；盐随项目存库，后台新建项目自动生成。
- `codes` 表新增 `project` 列，默认 `hongguo`；老库启动时自动 `ALTER TABLE` 补列（Turso 忽略 duplicate column / PostgreSQL 用 `ADD COLUMN IF NOT EXISTS`），老码自动归到 `hongguo`；`projects` 表若为空则写入上面两个默认项目。
- 核销按 `code + project` 双条件原子更新，红果的码拿到美柚接口只会报「激活码不存在 / 激活码格式不正确」，项目间互不串码。
- 管理后台：顶部按项目切换（`/admin?p=<slug>`），发码表单带项目下拉框，可新建项目（名称 / slug / 前缀），可对项目单独停用 / 启用（停用后该项目的激活接口返回 403）。
- 命令行（仓库版单文件）：`python app.py add --project meiyou --count 5`、`list --project`、`stats --project`、`projects`（列项目与统计）。
- 上线新 App 只需：后台新建项目 → 把新包里的激活地址写成 `https://<域名>/api/<slug>/activate` → 重新打包。若要用非 2~4 位前缀的特殊格式，才需要改代码。

自测新增 `moonbase/test_app.py`（Flask 路由，SQLite 本地模式）与 `moonbase/test_tursostore.py` 的多项目断言：`python test_app.py`、`python test_tursostore.py`、根目录 `python test_api.py`。

## 一机一码：发码时绑定设备号（2026-12-22 更新）

发码时把目标设备的设备号一起填进去，该码就只在那台设备上能激活，用过一次即失效。仍保留不填设备号的通用码（首次激活时把设备号记到 `device_id`）。

- 后台发码表单多了「绑定设备号」多行输入框：**每行一个设备号**（也支持逗号分隔），一行生成一个码，填了它就忽略「数量」。输入会去重、转小写、截断到 128 字符。
- 绑定结果页直接显示 `激活码  ->  设备号` 对照，复制发给人即可。管理页表格的「使用/绑定设备」列：未使用时显示绑定的设备号并标「（已绑定）」，使用后显示实际激活的设备。
- 命令行：`python app.py add --project meiyou --device <设备号> --device <设备号> ...`（可重复，每个设备一个码）。
- 存储复用 `codes.device_id`：发码时写入即绑定；核销 SQL 变成 `WHERE code=? AND project=? AND used_at IS NULL AND (device_id IS NULL OR device_id = ?)`，所以并发下也不会被别的设备抢走。
- 三种失败提示区分开：`激活码不存在` / `该激活码已被使用` / `该激活码与当前设备不匹配`（码未用但设备号不符）。
- 设备号来源：App 激活弹窗里的「复制设备号」按钮（Android `Settings.Secure.ANDROID_ID`，16 位十六进制）。

用户拿到包 → 打开 App 激活弹窗 → 点「复制设备号」发给你 → 后台把设备号粘进「绑定设备号」生成一个码 → 把码发给他 → 他激活成功，这个码同时作废；同一个码在别的手机上激活会被拒。

## 联网复核 + 解绑 / 作废（2026-12-22 更新）

给「不需要用户报设备号、但要求一码一机、可远程停用」的客户端（如咪兔QQ连连看助手启动器）用：

- **自动一机一绑**：后台发码时「绑定设备号」留空即可。第一台来激活的设备会被服务端记到 `codes.device_id`，之后同一码在别的设备上激活会报「该激活码已被使用」，无需用户提供机器码。
- **联网复核**：客户端首次激活保存服务端返回的 `token`；之后启动（或定期）调 `POST /api/<slug>/verify` 提交 `{code, device_id, token}`，服务端确认该码仍存在、仍绑定这台设备且 token 一致才放行。校验只读，不消耗、不改变状态。
- **后台「解绑」**（管理页每行一个按钮，`POST /admin/reset`，带 CSRF）：清空 `used_at`、`device_id`、`token`，该码恢复为未使用，可用于用户换电脑 / 重装后重新激活（谁先拿来激活就绑谁，操作前确认清楚）。客户端下次复核会得到「该激活码尚未激活」并回到激活窗口。
- **后台「作废」**（`POST /admin/delete`，带 CSRF）：删除该码。客户端下次复核得到「激活码不存在」，立即停用。删除不可恢复。
- 存储层新增 `verify_code / reset_code / delete_code`（SQLite `gate.py`、`tursostore.py`、`pgstore.py` 三套接口一致），根目录 `app.py` 同步支持。
- 自测：`test_api.py`、`moonbase/test_app.py` 新增 verify / reset / delete 断言（正确 token 通过、错设备、错 token、解绑后失效并可重新绑定、作废后激活与校验都返回不存在、CSRF 坏 token 返回 403）。

