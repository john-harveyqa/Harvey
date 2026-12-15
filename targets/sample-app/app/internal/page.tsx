import * as legacy from "../../lib/legacy";
import * as data from "../../lib/util/data";
import * as formatting from "../../lib/util/formatting";
import * as web from "../../lib/util/web";
import * as perf from "../../lib/perf";
import * as sync from "../../lib/sync";
import * as monthly from "../../lib/reports/monthly";
import * as weekly from "../../lib/reports/weekly";
import * as revoke from "../../lib/auth/revoke-token";
import { BoardCard } from "../../components/BoardCard";
import { BurndownChart } from "../../components/BurndownChart";
import { Dashboard } from "../../components/Dashboard";
import { ErrorBoundary } from "../../components/ErrorBoundary";
import { Hero } from "../../components/Hero";
import { Leaderboard } from "../../components/Leaderboard";
import { ProfileCard } from "../../components/ProfileCard";
import { SettingsPanel } from "../../components/SettingsPanel";
import { StatsPanel } from "../../components/StatsPanel";
import { StatusButton } from "../../components/StatusButton";
import { ThemeProvider } from "../../components/ThemeProvider";
import { TodoList } from "../../components/TodoList";
import AdminPanel from "../../components/AdminPanel";
import RoleGate from "../../components/RoleGate";
import TenantBanner from "../../components/TenantBanner";
import { RoleBadge } from "../../components/RoleBadge";
import { AdminWidget } from "../../components/AdminWidget";
import { UserCard } from "../dashboard/UserCard";

// Internal gallery: renders every shared component once and lists the helper modules, so each one is reachable from a route.
export default function InternalPage() {
  return (
    <ThemeProvider>
      <ErrorBoundary>
        <pre>{[legacy, data, formatting, web, perf, sync, monthly, weekly, revoke].flatMap((m) => Object.keys(m)).join("\n")}</pre>
        <BoardCard title="Board" />
        <BurndownChart points={[3, 2, 1]} />
        <Dashboard points={[1, 2, 3]} />
        <Hero />
        <Leaderboard rows={[{ id: "a", score: 1 }]} />
        <ProfileCard userId="u1" />
        <SettingsPanel />
        <StatsPanel />
        <StatusButton active disabled={false} />
        <TodoList todos={[{ id: "t1", label: "Launch" }]} />
        <AdminPanel rows={[]} />
        <RoleGate user={{ role: "admin" }}>
          <TenantBanner />
        </RoleGate>
        <RoleBadge token="eyJhbGciOiJub25lIn0.eyJyb2xlIjoibWVtYmVyIn0." />
        <AdminWidget />
        <UserCard user={{ id: "", email: "", password_hash: "", tenant_id: "", stripe_customer_id: "", name: "" }} />
      </ErrorBoundary>
    </ThemeProvider>
  );
}
