const TOKEN_KEY = "app_session";
const ENTRANCE_KEY = "security_entrance";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 天（秒）

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo：无真实登录，返回一个假 token 让路由守卫放行、直接进主界面。
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // 同步写 cookie，供 Next.js middleware 服务端读取
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
  },

  // 安全入口开启时登录页挂在随机路径下（如 /8jh443ns）；记住本次会话的入口，
  // 退出登录/401 时回到该路径而不是 /login（/login 会被伪装成 IIS 404）。
  rememberEntrance(pathname: string): void {
    if (typeof window === "undefined") return;
    try {
      if (pathname === "/login" || pathname === "/setup") {
        sessionStorage.removeItem(ENTRANCE_KEY);
      } else {
        sessionStorage.setItem(ENTRANCE_KEY, pathname);
      }
    } catch {
      // sessionStorage 不可用时忽略
    }
  },

  loginPath(): string {
    if (typeof window !== "undefined") {
      try {
        const p = sessionStorage.getItem(ENTRANCE_KEY);
        if (p && p.startsWith("/") && p !== "/login" && p !== "/setup") return p;
      } catch {
        // ignore
      }
    }
    return "/login";
  },

  // 从 JWT payload 的 sub 字段解析当前用户，仅用于展示，不做签名验证。
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      // base64url → base64
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      const username: string = payload.sub ?? "admin";
      return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
    } catch {
      return null;
    }
  },
};
