import { Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import type { AppVariables, Env, SessionUser } from './types';
import {
  beijingDateString,
  checkRateLimit,
  generateToken,
  getClientIp,
  hashPassword,
  sha256Hex,
  verifyPassword,
  verifyTurnstile
} from './lib/security';
import { logEvent } from './lib/audit';

const SESSION_COOKIE = 'dnfm_session';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const USERNAME_RE = /^[\u4e00-\u9fa5a-zA-Z0-9_-]{3,20}$/;

const app = new Hono<{ Bindings: Env; Variables: AppVariables }>();

function intEnv(val: string | undefined, fallback: number): number {
  const n = Number(val);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function isHttps(url: string): boolean {
  return url.startsWith('https://');
}

// Attach current user from session cookie on every /api/* request
app.use('/api/*', async (c, next) => {
  c.set('user', null);
  const rawToken = getCookie(c, SESSION_COOKIE);
  if (rawToken) {
    const tokenHash = await sha256Hex(rawToken);
    const row = await c.env.DB.prepare(
      `SELECT u.id, u.username, u.nickname, u.role, u.status, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
      .bind(tokenHash)
      .first<SessionUser & { expires_at: number }>();

    if (row && row.expires_at > Date.now() && row.status === 'active') {
      c.set('user', {
        id: row.id,
        username: row.username,
        nickname: row.nickname,
        role: row.role,
        status: row.status
      });
    } else if (row) {
      await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
      deleteCookie(c, SESSION_COOKIE, { path: '/' });
    }
  }
  await next();
});

// Admin guard middleware
app.use('/api/admin/*', async (c, next) => {
  const user = c.get('user');
  if (!user) return c.json({ error: '请先登录' }, 401);
  if (user.role !== 'admin') return c.json({ error: '仅管理员可访问' }, 403);
  await next();
});

// Public site config & registration quota status
app.get('/api/config', async c => {
  const maxDaily = intEnv(c.env.MAX_DAILY_REGISTRATIONS, 100);
  const today = beijingDateString();
  const row = await c.env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM users WHERE register_day = ?'
  )
    .bind(today)
    .first<{ cnt: number }>();
  const todayCount = row?.cnt ?? 0;

  return c.json({
    siteName: c.env.SITE_NAME || 'DNF 手游百宝箱',
    maxDailyRegistrations: maxDaily,
    todayRegistrations: todayCount,
    remainingToday: Math.max(0, maxDaily - todayCount),
    turnstileSiteKey: c.env.TURNSTILE_SITE_KEY || null,
    user: c.get('user')
  });
});

// Auth: Register (Open registration with daily 100 cap + per-IP rate limit + optional Turnstile)
app.post('/api/auth/register', async c => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body !== 'object') {
    return c.json({ error: '请求格式不正确' }, 400);
  }

  // Honeypot field for simple bots
  if (typeof body.website === 'string' && body.website.trim() !== '') {
    return c.json({ error: '注册请求被拒绝' }, 400);
  }

  const username = String(body.username ?? '').trim();
  const password = String(body.password ?? '');
  const nickname = String(body.nickname ?? '').trim() || username;
  const turnstileToken = String(body.turnstileToken ?? '');

  if (!USERNAME_RE.test(username)) {
    return c.json({ error: '用户名需为 3~20 位中文、字母、数字、下划线或连字符' }, 400);
  }
  if (password.length < 6 || password.length > 64) {
    return c.json({ error: '密码长度需在 6~64 位之间' }, 400);
  }
  if (nickname.length > 20) {
    return c.json({ error: '昵称最多 20 个字符' }, 400);
  }

  const ip = getClientIp(c);

  // Optional Turnstile verification
  if (c.env.TURNSTILE_SECRET_KEY) {
    const ok = await verifyTurnstile(c.env.TURNSTILE_SECRET_KEY, turnstileToken, ip);
    if (!ok) {
      return c.json({ error: '人机验证失败，请刷新重试' }, 400);
    }
  }

  // Per-IP rate limit (prevent single IP from exhausting the 100 daily cap)
  const ipLimit = intEnv(c.env.MAX_IP_REGISTER_PER_HOUR, 5);
  const ipCheck = await checkRateLimit(c.env.DB, `reg_ip:${ip}`, ipLimit, 60 * 60 * 1000);
  if (!ipCheck.allowed) {
    return c.json(
      { error: `当前网络注册过于频繁，请 ${Math.ceil(ipCheck.retryAfterSec / 60)} 分钟后再试` },
      429
    );
  }

  // Global daily registration cap (Beijing time YYYY-MM-DD)
  const maxDaily = intEnv(c.env.MAX_DAILY_REGISTRATIONS, 100);
  const today = beijingDateString();
  const todayRow = await c.env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM users WHERE register_day = ?'
  )
    .bind(today)
    .first<{ cnt: number }>();

  if ((todayRow?.cnt ?? 0) >= maxDaily) {
    return c.json(
      { error: `今日注册名额已满（每日限 ${maxDaily} 人），请明天再试` },
      429
    );
  }

  // Check duplicate username
  const dup = await c.env.DB.prepare('SELECT id FROM users WHERE username = ?')
    .bind(username)
    .first<{ id: number }>();
  if (dup) {
    return c.json({ error: '该用户名已被注册，请换一个' }, 409);
  }

  // First user ever becomes admin automatically
  const totalRow = await c.env.DB.prepare('SELECT COUNT(*) as cnt FROM users').first<{ cnt: number }>();
  const role: 'admin' | 'user' = (totalRow?.cnt ?? 0) === 0 ? 'admin' : 'user';

  const passwordHash = await hashPassword(password);
  const insert = await c.env.DB.prepare(
    `INSERT INTO users (username, nickname, password_hash, role, status, register_ip, register_day, last_login_at)
     VALUES (?, ?, ?, ?, 'active', ?, ?, datetime('now'))`
  )
    .bind(username, nickname, passwordHash, role, ip, today)
    .run();

  const userId = Number(insert.meta.last_row_id);
  const token = generateToken(32);
  const tokenHash = await sha256Hex(token);
  const expiresAt = Date.now() + SESSION_TTL_MS;

  await c.env.DB.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(tokenHash, userId, expiresAt, ip, (c.req.header('User-Agent') || '').slice(0, 240))
    .run();

  setCookie(c, SESSION_COOKIE, token, {
    path: '/',
    httpOnly: true,
    sameSite: 'Lax',
    secure: isHttps(c.req.url),
    maxAge: Math.floor(SESSION_TTL_MS / 1000)
  });

  await logEvent(c, {
    action: 'register',
    userId,
    username,
    detail: role === 'admin' ? '首个注册用户，自动设为管理员' : '新用户注册'
  });

  return c.json(
    {
      user: { id: userId, username, nickname, role, status: 'active' }
    },
    201
  );
});

// Auth: Login
app.post('/api/auth/login', async c => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body !== 'object') {
    return c.json({ error: '请求格式不正确' }, 400);
  }

  const username = String(body.username ?? '').trim();
  const password = String(body.password ?? '');
  if (!username || !password) {
    return c.json({ error: '请输入用户名和密码' }, 400);
  }

  const ip = getClientIp(c);
  const loginLimit = intEnv(c.env.MAX_IP_LOGIN_PER_15MIN, 20);
  const rl = await checkRateLimit(c.env.DB, `login_ip:${ip}`, loginLimit, 15 * 60 * 1000);
  if (!rl.allowed) {
    return c.json({ error: '登录尝试过于频繁，请稍后再试' }, 429);
  }

  const row = await c.env.DB.prepare(
    'SELECT id, username, nickname, password_hash, role, status FROM users WHERE username = ?'
  )
    .bind(username)
    .first<SessionUser & { password_hash: string }>();

  if (!row) {
    return c.json({ error: '用户名或密码错误' }, 401);
  }
  if (row.status !== 'active') {
    return c.json({ error: '该账号已被停用，请联系管理员' }, 403);
  }

  const valid = await verifyPassword(password, row.password_hash);
  if (!valid) {
    return c.json({ error: '用户名或密码错误' }, 401);
  }

  const token = generateToken(32);
  const tokenHash = await sha256Hex(token);
  const expiresAt = Date.now() + SESSION_TTL_MS;

  await c.env.DB.batch([
    c.env.DB.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").bind(row.id),
    c.env.DB.prepare(
      'INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?)'
    ).bind(tokenHash, row.id, expiresAt, ip, (c.req.header('User-Agent') || '').slice(0, 240))
  ]);

  setCookie(c, SESSION_COOKIE, token, {
    path: '/',
    httpOnly: true,
    sameSite: 'Lax',
    secure: isHttps(c.req.url),
    maxAge: Math.floor(SESSION_TTL_MS / 1000)
  });

  await logEvent(c, { action: 'login', userId: row.id, username: row.username });

  return c.json({
    user: {
      id: row.id,
      username: row.username,
      nickname: row.nickname,
      role: row.role,
      status: row.status
    }
  });
});

// Auth: Logout
app.post('/api/auth/logout', async c => {
  const rawToken = getCookie(c, SESSION_COOKIE);
  if (rawToken) {
    const tokenHash = await sha256Hex(rawToken);
    await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
  }
  deleteCookie(c, SESSION_COOKIE, { path: '/' });
  if (c.get('user')) {
    await logEvent(c, { action: 'logout' });
  }
  return c.json({ ok: true });
});

app.get('/api/auth/me', c => c.json({ user: c.get('user') }));

// Auth: Change Password
app.post('/api/auth/change-password', async c => {
  const user = c.get('user');
  if (!user) return c.json({ error: '请先登录' }, 401);

  const body = await c.req.json().catch(() => null);
  if (!body || typeof body !== 'object') {
    return c.json({ error: '请求格式不正确' }, 400);
  }

  const oldPassword = String(body.oldPassword ?? '');
  const newPassword = String(body.newPassword ?? '');
  if (!oldPassword || !newPassword) {
    return c.json({ error: '请输入原密码和新密码' }, 400);
  }
  if (newPassword.length < 6 || newPassword.length > 64) {
    return c.json({ error: '新密码长度需在 6~64 位之间' }, 400);
  }
  if (oldPassword === newPassword) {
    return c.json({ error: '新密码不能与原密码相同' }, 400);
  }

  const row = await c.env.DB.prepare('SELECT password_hash FROM users WHERE id = ?')
    .bind(user.id)
    .first<{ password_hash: string }>();
  if (!row) return c.json({ error: '用户不存在' }, 404);

  const valid = await verifyPassword(oldPassword, row.password_hash);
  if (!valid) {
    return c.json({ error: '原密码不正确' }, 401);
  }

  const newHash = await hashPassword(newPassword);
  const rawToken = getCookie(c, SESSION_COOKIE);
  const currentTokenHash = rawToken ? await sha256Hex(rawToken) : '';

  await c.env.DB.batch([
    c.env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(newHash, user.id),
    c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').bind(
      user.id,
      currentTokenHash
    )
  ]);

  await logEvent(c, { action: 'change_password', detail: '用户自行修改密码' });
  return c.json({ ok: true });
});

// Public Tools Directory
app.get('/api/tools', async c => {
  const { results } = await c.env.DB.prepare(
    `SELECT id, slug, name, category, summary, badge, url, is_external, login_required, use_count
     FROM tools
     WHERE enabled = 1
     ORDER BY sort_order ASC, id ASC`
  ).all();
  return c.json({ tools: results });
});

app.post('/api/tools/:slug/track', async c => {
  const slug = c.req.param('slug');
  const tool = await c.env.DB.prepare(
    'SELECT id, name, login_required FROM tools WHERE slug = ? AND enabled = 1'
  )
    .bind(slug)
    .first<{ id: number; name: string; login_required: number }>();

  if (!tool) return c.json({ error: '工具不存在' }, 404);
  if (tool.login_required && !c.get('user')) {
    return c.json({ error: '该工具需要登录后使用' }, 401);
  }

  await c.env.DB.prepare('UPDATE tools SET use_count = use_count + 1 WHERE id = ?')
    .bind(tool.id)
    .run();
  await logEvent(c, { action: 'use_tool', targetType: 'tool', targetId: slug, detail: tool.name });
  return c.json({ ok: true });
});

// Cloud sync for user tool states (e.g. kuajie calculator gear config)
app.get('/api/tool-state/:slug', async c => {
  const user = c.get('user');
  if (!user) return c.json({ error: '请先登录' }, 401);
  const slug = c.req.param('slug');
  const row = await c.env.DB.prepare(
    'SELECT state_json, updated_at FROM user_tool_states WHERE user_id = ? AND tool_slug = ?'
  )
    .bind(user.id, slug)
    .first<{ state_json: string; updated_at: string }>();
  if (!row) return c.json({ state: null, updatedAt: null });
  try {
    return c.json({ state: JSON.parse(row.state_json), updatedAt: row.updated_at });
  } catch {
    return c.json({ state: null, updatedAt: null });
  }
});

app.put('/api/tool-state/:slug', async c => {
  const user = c.get('user');
  if (!user) return c.json({ error: '请先登录' }, 401);
  const slug = c.req.param('slug').slice(0, 64);
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body.state !== 'object' || body.state === null) {
    return c.json({ error: '无效的状态数据' }, 400);
  }
  const serialized = JSON.stringify(body.state);
  if (serialized.length > 32768) {
    return c.json({ error: '保存数据过大' }, 400);
  }
  await c.env.DB.prepare(
    `INSERT INTO user_tool_states (user_id, tool_slug, state_json, updated_at)
     VALUES (?, ?, ?, datetime('now'))
     ON CONFLICT(user_id, tool_slug) DO UPDATE SET state_json = excluded.state_json, updated_at = datetime('now')`
  )
    .bind(user.id, slug, serialized)
    .run();
  await logEvent(c, { action: 'save_tool_state', targetType: 'tool', targetId: slug });
  return c.json({ ok: true });
});

// Guides Directory & Reader
app.get('/api/guides', async c => {
  const category = (c.req.query('category') || '').trim();
  const q = (c.req.query('q') || '').trim();
  const conditions = ['published = 1'];
  const params: unknown[] = [];

  if (category && category !== '全部') {
    conditions.push('category = ?');
    params.push(category);
  }
  if (q) {
    conditions.push('(title LIKE ? OR summary LIKE ? OR tags LIKE ?)');
    const like = `%${q}%`;
    params.push(like, like, like);
  }

  const sql = `SELECT id, title, category, tags, summary, login_required, pinned, view_count, created_at, updated_at
               FROM guides
               WHERE ${conditions.join(' AND ')}
               ORDER BY pinned DESC, updated_at DESC, id DESC`;
  const { results } = await c.env.DB.prepare(sql).bind(...params).all();
  return c.json({ guides: results });
});

app.get('/api/guides/:id', async c => {
  const id = Number(c.req.param('id'));
  if (!Number.isInteger(id) || id <= 0) return c.json({ error: '攻略 ID 无效' }, 400);

  const guide = await c.env.DB.prepare(
    `SELECT id, title, category, tags, summary, content, login_required, pinned, published, view_count, created_at, updated_at
     FROM guides WHERE id = ?`
  )
    .bind(id)
    .first<Record<string, unknown>>();

  const user = c.get('user');
  if (!guide || (!guide.published && user?.role !== 'admin')) {
    return c.json({ error: '攻略不存在' }, 404);
  }

  const locked = Boolean(guide.login_required) && !user;
  if (!locked) {
    await c.env.DB.prepare('UPDATE guides SET view_count = view_count + 1 WHERE id = ?')
      .bind(id)
      .run();
    await logEvent(c, {
      action: 'view_guide',
      targetType: 'guide',
      targetId: id,
      detail: String(guide.title)
    });
  }

  return c.json({
    guide: {
      ...guide,
      content: locked ? null : guide.content,
      locked
    }
  });
});

// ================= ADMIN APIs =================

app.get('/api/admin/stats', async c => {
  const maxDaily = intEnv(c.env.MAX_DAILY_REGISTRATIONS, 100);
  const today = beijingDateString();

  const [usersStat, todayReg, guidesCount, toolsCount, todayEvents, topTools, topGuides, recentDaily] =
    await Promise.all([
      c.env.DB.prepare(
        "SELECT COUNT(*) as total, SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) as active FROM users"
      ).first<{ total: number; active: number }>(),
      c.env.DB.prepare('SELECT COUNT(*) as cnt FROM users WHERE register_day = ?')
        .bind(today)
        .first<{ cnt: number }>(),
      c.env.DB.prepare('SELECT COUNT(*) as cnt FROM guides').first<{ cnt: number }>(),
      c.env.DB.prepare('SELECT COUNT(*) as cnt FROM tools WHERE enabled = 1').first<{ cnt: number }>(),
      c.env.DB.prepare(
        "SELECT COUNT(*) as cnt FROM audit_logs WHERE date(created_at, '+8 hours') = ?"
      )
        .bind(today)
        .first<{ cnt: number }>(),
      c.env.DB.prepare(
        'SELECT slug, name, use_count FROM tools ORDER BY use_count DESC, id ASC LIMIT 6'
      ).all(),
      c.env.DB.prepare(
        'SELECT id, title, view_count, login_required FROM guides ORDER BY view_count DESC, id DESC LIMIT 6'
      ).all(),
      c.env.DB.prepare(
        `SELECT date(created_at, '+8 hours') as day, COUNT(*) as events, COUNT(DISTINCT user_id) as active_users
         FROM audit_logs
         WHERE created_at >= datetime('now', '-7 days')
         GROUP BY day
         ORDER BY day DESC`
      ).all()
    ]);

  return c.json({
    totalUsers: usersStat?.total ?? 0,
    activeUsers: usersStat?.active ?? 0,
    todayRegistrations: todayReg?.cnt ?? 0,
    maxDailyRegistrations: maxDaily,
    totalGuides: guidesCount?.cnt ?? 0,
    activeTools: toolsCount?.cnt ?? 0,
    todayEvents: todayEvents?.cnt ?? 0,
    topTools: topTools.results,
    topGuides: topGuides.results,
    recentDaily: recentDaily.results
  });
});

app.get('/api/admin/users', async c => {
  const { results } = await c.env.DB.prepare(
    `SELECT id, username, nickname, role, status, register_ip, register_day, created_at, last_login_at
     FROM users
     ORDER BY id DESC
     LIMIT 200`
  ).all();
  return c.json({ users: results });
});

app.patch('/api/admin/users/:id', async c => {
  const id = Number(c.req.param('id'));
  const currentUser = c.get('user')!;
  if (id === currentUser.id) {
    return c.json({ error: '不能修改自己的管理员角色或停用自己' }, 400);
  }
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body !== 'object') return c.json({ error: '参数错误' }, 400);

  const updates: string[] = [];
  const params: unknown[] = [];

  if (body.role === 'admin' || body.role === 'user') {
    updates.push('role = ?');
    params.push(body.role);
  }
  if (body.status === 'active' || body.status === 'disabled') {
    updates.push('status = ?');
    params.push(body.status);
  }
  if (!updates.length) return c.json({ error: '没有可更新的字段' }, 400);

  params.push(id);
  await c.env.DB.prepare(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`)
    .bind(...params)
    .run();

  if (body.status === 'disabled') {
    await c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id).run();
  }

  await logEvent(c, {
    action: 'admin_update',
    targetType: 'user',
    targetId: id,
    detail: JSON.stringify(body)
  });

  return c.json({ ok: true });
});

app.post('/api/admin/users/:id/reset-password', async c => {
  const id = Number(c.req.param('id'));
  const currentUser = c.get('user')!;
  if (!Number.isInteger(id) || id <= 0) return c.json({ error: '用户 ID 无效' }, 400);
  if (id === currentUser.id) {
    return c.json({ error: '不能在此重置自己的密码，请在首页右上角修改密码' }, 400);
  }
  const body = await c.req.json().catch(() => null);
  const newPassword = String(body?.newPassword ?? '');
  if (newPassword.length < 6 || newPassword.length > 64) {
    return c.json({ error: '新密码长度需在 6~64 位之间' }, 400);
  }

  const target = await c.env.DB.prepare('SELECT id, username FROM users WHERE id = ?')
    .bind(id)
    .first<{ id: number; username: string }>();
  if (!target) return c.json({ error: '用户不存在' }, 404);

  const newHash = await hashPassword(newPassword);
  await c.env.DB.batch([
    c.env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(newHash, id),
    c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id)
  ]);

  await logEvent(c, {
    action: 'admin_update',
    targetType: 'user',
    targetId: id,
    detail: `重置用户 ${target.username} 的密码`
  });

  return c.json({ ok: true });
});

// Admin Guides CRUD
app.get('/api/admin/guides', async c => {
  const { results } = await c.env.DB.prepare(
    'SELECT * FROM guides ORDER BY pinned DESC, updated_at DESC, id DESC'
  ).all();
  return c.json({ guides: results });
});

app.post('/api/admin/guides', async c => {
  const body = await c.req.json().catch(() => null);
  const title = String(body?.title ?? '').trim();
  if (!title) return c.json({ error: '请输入攻略标题' }, 400);

  const res = await c.env.DB.prepare(
    `INSERT INTO guides (title, category, tags, summary, content, login_required, pinned, published, author_id)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      title,
      String(body.category ?? '版本攻略').trim() || '版本攻略',
      String(body.tags ?? '').trim(),
      String(body.summary ?? '').trim(),
      String(body.content ?? ''),
      body.login_required ? 1 : 0,
      body.pinned ? 1 : 0,
      body.published === false ? 0 : 1,
      c.get('user')!.id
    )
    .run();

  const id = Number(res.meta.last_row_id);
  await logEvent(c, { action: 'admin_update', targetType: 'guide', targetId: id, detail: `新增攻略: ${title}` });
  return c.json({ id }, 201);
});

app.put('/api/admin/guides/:id', async c => {
  const id = Number(c.req.param('id'));
  const body = await c.req.json().catch(() => null);
  const title = String(body?.title ?? '').trim();
  if (!title) return c.json({ error: '请输入攻略标题' }, 400);

  await c.env.DB.prepare(
    `UPDATE guides
     SET title = ?, category = ?, tags = ?, summary = ?, content = ?, login_required = ?, pinned = ?, published = ?, updated_at = datetime('now')
     WHERE id = ?`
  )
    .bind(
      title,
      String(body.category ?? '版本攻略').trim() || '版本攻略',
      String(body.tags ?? '').trim(),
      String(body.summary ?? '').trim(),
      String(body.content ?? ''),
      body.login_required ? 1 : 0,
      body.pinned ? 1 : 0,
      body.published === false ? 0 : 1,
      id
    )
    .run();

  await logEvent(c, { action: 'admin_update', targetType: 'guide', targetId: id, detail: `更新攻略: ${title}` });
  return c.json({ ok: true });
});

app.delete('/api/admin/guides/:id', async c => {
  const id = Number(c.req.param('id'));
  await c.env.DB.prepare('DELETE FROM guides WHERE id = ?').bind(id).run();
  await logEvent(c, { action: 'admin_update', targetType: 'guide', targetId: id, detail: '删除攻略' });
  return c.json({ ok: true });
});

// Admin Tools CRUD
app.get('/api/admin/tools', async c => {
  const { results } = await c.env.DB.prepare(
    'SELECT * FROM tools ORDER BY sort_order ASC, id ASC'
  ).all();
  return c.json({ tools: results });
});

app.post('/api/admin/tools', async c => {
  const body = await c.req.json().catch(() => null);
  const slug = String(body?.slug ?? '').trim();
  const name = String(body?.name ?? '').trim();
  const url = String(body?.url ?? '').trim();
  if (!slug || !name || !url) return c.json({ error: '标识、名称和链接不能为空' }, 400);

  const res = await c.env.DB.prepare(
    `INSERT INTO tools (slug, name, category, summary, badge, url, is_external, login_required, enabled, sort_order)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      slug,
      name,
      String(body.category ?? '实用工具').trim() || '实用工具',
      String(body.summary ?? '').trim(),
      String(body.badge ?? '').trim(),
      url,
      url.startsWith('http://') || url.startsWith('https://') ? 1 : 0,
      body.login_required ? 1 : 0,
      body.enabled === false ? 0 : 1,
      Number(body.sort_order) || 100
    )
    .run();

  const id = Number(res.meta.last_row_id);
  await logEvent(c, { action: 'admin_update', targetType: 'tool', targetId: slug, detail: `新增工具: ${name}` });
  return c.json({ id }, 201);
});

app.put('/api/admin/tools/:id', async c => {
  const id = Number(c.req.param('id'));
  const body = await c.req.json().catch(() => null);
  const name = String(body?.name ?? '').trim();
  const url = String(body?.url ?? '').trim();
  if (!name || !url) return c.json({ error: '名称和链接不能为空' }, 400);

  await c.env.DB.prepare(
    `UPDATE tools
     SET name = ?, category = ?, summary = ?, badge = ?, url = ?, is_external = ?, login_required = ?, enabled = ?, sort_order = ?, updated_at = datetime('now')
     WHERE id = ?`
  )
    .bind(
      name,
      String(body.category ?? '实用工具').trim() || '实用工具',
      String(body.summary ?? '').trim(),
      String(body.badge ?? '').trim(),
      url,
      url.startsWith('http://') || url.startsWith('https://') ? 1 : 0,
      body.login_required ? 1 : 0,
      body.enabled === false ? 0 : 1,
      Number(body.sort_order) || 100,
      id
    )
    .run();

  await logEvent(c, { action: 'admin_update', targetType: 'tool', targetId: id, detail: `更新工具: ${name}` });
  return c.json({ ok: true });
});

app.delete('/api/admin/tools/:id', async c => {
  const id = Number(c.req.param('id'));
  await c.env.DB.prepare('DELETE FROM tools WHERE id = ?').bind(id).run();
  await logEvent(c, { action: 'admin_update', targetType: 'tool', targetId: id, detail: '删除工具' });
  return c.json({ ok: true });
});

// Admin Audit Logs
app.get('/api/admin/logs', async c => {
  const action = (c.req.query('action') || '').trim();
  const limit = Math.min(200, Math.max(10, Number(c.req.query('limit')) || 80));
  const sql = action
    ? 'SELECT * FROM audit_logs WHERE action = ? ORDER BY id DESC LIMIT ?'
    : 'SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?';
  const stmt = action ? c.env.DB.prepare(sql).bind(action, limit) : c.env.DB.prepare(sql).bind(limit);
  const { results } = await stmt.all();
  return c.json({ logs: results });
});

// Serve static assets for all non-API routes
app.all('*', c => c.env.ASSETS.fetch(c.req.raw));

export default app;
