# Web Launcher Dashboard 访问令牌

- **配置**：`launcher-config.json` 与主配置同目录，字段 `dashboard_token`（随机生成并持久化）、`auth_signing_key`（Cookie 派生用，勿泄露）。
- **环境变量**：`PICOCLAW_LAUNCHER_TOKEN` 非空时覆盖文件中的 `dashboard_token`（不写回文件）。
- **访问**：未携带有效会话 Cookie 且未使用 `Authorization: Bearer <dashboard_token>` 时，浏览器访问根路径会重定向到 `/launcher-login`；`/api/*` 返回 `401` 与 JSON `{"error":"unauthorized"}`。
- **登录**：`POST /api/auth/login`，JSON `{"token":"..."}`，成功则设置 HttpOnly Cookie（约 30 天）。浏览器也可打开 `/launcher-login?token=<dashboard_token>`，与 Jupyter 类似会自动提交登录并从地址栏去掉 `token` 查询参数。
