# DNF 手游百宝箱 (`dnfm-hub`)

基于 **Cloudflare Workers + Static Assets + Hono + D1** 的 DNF 手游工具与攻略黄页，专为手机端与小团队/玩家社区设计，完全运行在 Cloudflare 免费额度内。

## 核心功能

- **黄页导航首页**（`/`）：分类展示实用小工具与最新攻略，支持关键词搜索、分类筛选、公开与「登录可见」分层解锁。
- **内置小工具**：已集成 **80级套装潜能跨界计算器**（`/tools/kuajie.html`），登录后自动将装备配置同步到云端 D1。
- **防轰炸用户体系**：
  - 开放自由注册（账号 + 密码，PBKDF2 加盐哈希 + HttpOnly Cookie 会话）。
  - **每日注册上限**：全站按北京时间自然日最多允许 **100 人注册**（`MAX_DAILY_REGISTRATIONS` 可配置）。
  - **单 IP 频率限制**：每 IP 每小时最多 5 次注册、每 15 分钟最多 20 次登录，防止单一来源刷爆每日名额。
  - 预留 Cloudflare Turnstile 环境变量位（设置 `TURNSTILE_SITE_KEY` 和 `TURNSTILE_SECRET_KEY` 即可自动启用人机验证）。
  - **首个注册用户自动成为管理员**，无需手动操作数据库。
- **管理员后台**（`/admin.html`）：
  - **数据概览**：总用户数、今日注册 / 上限、近 7 天活跃趋势、热门工具与攻略排行。
  - **用户管理**：查看用户、切换管理员/普通角色、停用或启用账号。
  - **攻略与工具管理**：在线增删改 Markdown 攻略（支持置顶、登录可见）与黄页工具卡片。
  - **操作与使用日志**：记录注册、登录、使用工具、云端保存配置、阅读攻略与后台操作。

## 本地开发

```bash
npm install
npm run db:migrate:local
npm run dev
```

启动后访问 `http://localhost:8767`（或终端输出的本地地址）。注册的第一个账号将自动成为管理员，可在右上角进入 `/admin.html`。

## 部署到 Cloudflare Workers

1. **创建 D1 数据库**：
   ```bash
   npx wrangler d1 create dnfm-hub-db
   ```
   将命令行输出的 `database_id` 填入 `wrangler.jsonc` 中的 `REPLACE_WITH_YOUR_D1_DATABASE_ID`。

2. **执行线上数据库迁移**：
   ```bash
   npm run db:migrate:remote
   ```

3. **部署 Worker**：
   ```bash
   npm run deploy
   ```
   或在 Cloudflare Dashboard → **Workers 和 Pages** → **创建应用程序** → 连接 `madebyok/dnfm-hub` 仓库自动部署（构建命令留空或 `npm run typecheck`，部署命令 `npx wrangler deploy`）。

## 环境变量说明（`wrangler.jsonc`）

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `SITE_NAME` | `DNF 手游百宝箱` | 站点名称 |
| `MAX_DAILY_REGISTRATIONS` | `100` | 每日全站最大注册人数（北京时间自然日） |
| `MAX_IP_REGISTER_PER_HOUR` | `5` | 单 IP 每小时最大注册次数 |
| `MAX_IP_LOGIN_PER_15MIN` | `20` | 单 IP 每 15 分钟最大登录次数 |
| `TURNSTILE_SITE_KEY` | （选填） | Cloudflare Turnstile Site Key |
| `TURNSTILE_SECRET_KEY` | （选填，建议用 Secret） | Cloudflare Turnstile Secret Key |
