export type RoleLevel = "owner" | "management" | "local_admin" | "staff";

export interface UserSession {
  name: string;
  email: string;
  departmentStage: string;
  role: RoleLevel;
  loggedInAt: string;
}

export interface RolePermissions {
  label: string;
  canViewData: boolean;
  canProcessData: boolean;
  canAddData: boolean;
}

export const ROLE_PERMISSIONS: Record<RoleLevel, RolePermissions> = {
  owner: {
    label: "Owner",
    canViewData: true,
    canProcessData: true,
    canAddData: true,
  },
  management: {
    label: "Management / Administration",
    canViewData: true,
    canProcessData: true,
    canAddData: true,
  },
  local_admin: {
    label: "Senior Staff",
    canViewData: true,
    canProcessData: false,
    canAddData: false,
  },
  staff: {
    label: "Intern Staff",
    canViewData: true,
    canProcessData: false,
    canAddData: false,
  },
};

export const DEPARTMENT_STAGES = [
  "Executive & Strategy",
  "Platform & Infrastructure",
  "SRE / Incident Response",
  "Application Engineering",
  "Security & Compliance",
  "Operations & Support",
  "data & analytics",
  "Other",
];

const STORAGE_KEY = "tracegraph_user_session";

export function saveUserSession(session: UserSession): void {
  if (typeof window !== "undefined") {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(session));
  }
}

export function getUserSession(): UserSession | null {
  if (typeof window === "undefined") return null;
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as UserSession;
  } catch {
    return null;
  }
}

export function clearUserSession(): void {
  if (typeof window !== "undefined") {
    localStorage.removeItem(STORAGE_KEY);
  }
}

export function getPermissionsForRole(role?: RoleLevel): RolePermissions {
  if (!role || !ROLE_PERMISSIONS[role]) {
    return ROLE_PERMISSIONS.staff;
  }
  return ROLE_PERMISSIONS[role];
}