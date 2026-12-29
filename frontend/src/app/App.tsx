import { Navigate, Route, Routes } from "react-router-dom";
import { AppLayout } from "../layouts/AppLayout";
import { AdminSettingsPage } from "../pages/AdminSettingsPage";
import { AdminUsersPage } from "../pages/AdminUsersPage";
import { DashboardPage } from "../pages/DashboardPage";
import { LlmSettingsPage } from "../pages/LlmSettingsPage";
import { LoginPage } from "../pages/LoginPage";
import { MigratePage } from "../pages/MigratePage";
import { ProjectPage } from "../pages/ProjectPage";
import { ProjectsPage } from "../pages/ProjectsPage";
import { SourceServersPage } from "../pages/SourceServersPage";
import { useAuth } from "./auth";

export function App() {
  const { user } = useAuth();
  if (!user) return <LoginPage />;
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<DashboardPage />} />
        <Route path="/migrate" element={<MigratePage />} />
        <Route path="/projects" element={<ProjectsPage />} />
        <Route path="/projects/:projectId" element={<ProjectPage />} />
        <Route path="/source-servers" element={<SourceServersPage />} />
        <Route path="/admin/users" element={<AdminUsersPage />} />
        <Route path="/admin/llm" element={<LlmSettingsPage />} />
        <Route path="/admin/settings" element={<AdminSettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
