export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  MAX_DAILY_REGISTRATIONS?: string;
  MAX_IP_REGISTER_PER_HOUR?: string;
  MAX_IP_LOGIN_PER_15MIN?: string;
  SITE_NAME?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
}

export interface SessionUser {
  id: number;
  username: string;
  nickname: string;
  role: 'admin' | 'user';
  status: 'active' | 'disabled';
}

export type AppVariables = {
  user: SessionUser | null;
};
