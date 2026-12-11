import type { Context } from 'hono';
import type { AppVariables, Env } from '../types';
import { getClientIp } from './security';

export interface AuditPayload {
  action: string;
  targetType?: string;
  targetId?: string | number;
  detail?: string;
  userId?: number | null;
  username?: string | null;
}

export async function logEvent(
  c: Context<{ Bindings: Env; Variables: AppVariables }>,
  payload: AuditPayload
): Promise<void> {
  try {
    const user = c.get('user');
    const userId = payload.userId !== undefined ? payload.userId : user?.id ?? null;
    const username = payload.username !== undefined ? payload.username : user?.username ?? null;
    const ip = getClientIp(c);
    const ua = (c.req.header('User-Agent') || '').slice(0, 240);

    await c.env.DB.prepare(
      `INSERT INTO audit_logs (user_id, username, action, target_type, target_id, detail, ip, user_agent)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        userId,
        username,
        payload.action,
        payload.targetType ?? null,
        payload.targetId !== undefined ? String(payload.targetId) : null,
        payload.detail ?? null,
        ip,
        ua
      )
      .run();
  } catch {
    // Logging should never break user-facing requests.
  }
}
