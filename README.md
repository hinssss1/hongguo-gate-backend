# 红果激活码后台（轻量部署项目）

单文件 Python 服务（标准库 + SQLite，零第三方依赖）。激活码只认数据库中真实存在且未使用过的码，**每个激活码只能成功核销一次**。

## 目录结构

```
backend/
├── app.py                     # 服务端（HTTP API + 管理页 + CLI）
├── test_api.py                # 集成自测（临时数据库，可直接运行）
├── Dockerfile
├── docker-compose.yml
├── .env.example               # 环境变量示例（复制为 .env）
└── deploy/
    ├── hongguo-gate.service   # systemd 服务示例
    └── Caddyfile.example      # Caddy HTTPS 反代示例
```

## 方式一：直接运行（最快）

需要 Python 3.8+（服务器自带 python3 即可），无需安装任何依赖：

```bash
cd backend
python3 app.py add --count 10 --note "第一批"   # 生成 10 个激活码并打印
python3 app.py list                              # 查看激活码状态
HG_ADMIN_TOKEN='一串足够长的随机串' python3 app.py serve --host 0.0.0.0 --port 8787
```

默认数据库在 `backend/data/codes.db`。启动后：

- 验证接口：`POST http://<服务器>:8787/api/activate`
- 健康检查：`GET http://<服务器>:8787/healthz`
- 管理页：`http://<服务器>:8787/admin?token=<HG_ADMIN_TOKEN>`（可在页面里填数量、备注生成激活码并查看使用状态；不设 `HG_ADMIN_TOKEN` 则管理页关闭）

也可以纯命令行发码：`python3 app.py add --count 5 --note "第二批"`。

## 方式二：Docker Compose（推荐长期运行）

```bash
cd backend
cp .env.example .env
# 编辑 .env，把 HG_ADMIN_TOKEN 改成你自己的长随机串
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
# 编辑 /etc/systemd/system/hongguo-gate.service，取消 HG_ADMIN_TOKEN 的注释并改令牌
sudo systemctl daemon-reload
sudo systemctl enable --now hongguo-gate
```

## 配置项

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `HG_HOST` | `0.0.0.0` | 监听地址（放在反代后面建议 `127.0.0.1`） |
| `HG_PORT` | `8787` | 监听端口 |
| `HG_DB` | `backend/data/codes.db` | SQLite 数据库路径 |
| `HG_ADMIN_TOKEN` | 空（关闭管理页） | 管理页 `/admin` 与 `/admin/add` 的令牌 |
| `HG_RATE_LIMIT` | `30` | 每个 IP 时间窗内最多激活请求数 |
| `HG_RATE_WINDOW` | `60` | 限流时间窗（秒） |
| `HG_TRUST_PROXY` | 空 | 设为 `1` 时从 `X-Forwarded-For` 取真实 IP（在反代后开启） |

## 接口协议（已与 APK 对齐）

`POST /api/activate`

```json
{"code": "HG-XXXX-XXXX", "device_id": "..."}
```

返回（HTTP 200，业务结果）：

```json
{"ok": true, "message": "激活成功", "token": "..."}
{"ok": false, "message": "激活码不存在"}
{"ok": false, "message": "该激活码已被使用"}
{"ok": false, "message": "激活码格式不正确"}
```

限流时 HTTP 429：`{"ok": false, "message": "请求过于频繁，请稍后再试"}`。

## 启用 HTTPS（强烈建议）

APK 中写的是完整 URL，生产环境请用域名 + HTTPS，例如用 Caddy（自动申请证书）：

```
gate.example.com {
    reverse_proxy 127.0.0.1:8787 {
        header_up X-Forwarded-For {remote_host}
    }
}
```

同时给服务加 `HG_TRUST_PROXY=1`，客户端 APK 用 `https://gate.example.com/api/activate` 作为验证地址重新打包（在 APK 构建端把该地址作为参数传给打包脚本即可）。

Nginx 反代要点：

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

## 自测

```bash
cd backend
python3 test_api.py
```

覆盖：健康检查、管理页鉴权、发码、正确激活、重复使用拒绝、不存在码拒绝、格式错拒绝、8 线程并发抢同一码仅 1 次成功、统计。

## 安全提醒

- 管理令牌 `HG_ADMIN_TOKEN` 请用长随机串，不要暴露在公网明文 HTTP 下；管理页用完即可关闭浏览器标签。
- 定期备份 `data/codes.db`；删除数据库等于清空全部激活码。
- 每个激活码只能成功使用一次；用户清数据/重装后需要新码。
- 后台日志不打印完整激活码（中间用 `***` 遮蔽）。
