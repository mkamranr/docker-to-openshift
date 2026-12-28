import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { AuthProvider } from "../app/auth";
import type { EnvRow } from "../services/types";
import { EnvTable } from "./environment/EnvironmentTab";
import { buildUploadForm } from "./sources/SourcesTab";

function row(over: Partial<EnvRow>): EnvRow {
  return {
    id: "d1", service_name: "api", variable_name: "LOG_LEVEL", scope: "service", source_type: "environment",
    source_file: "docker-compose.override.yml", source_line: 5, value: "debug", raw_value: "debug", fingerprint: null,
    is_sensitive: false, sensitivity_source: "auto", is_interpolation: false, is_effective: true,
    resolution_status: "resolved", variable_status: "resolved", precedence: 3, overridden_by_definition_id: null,
    references: [], note: null, ...over,
  };
}

describe("EnvTable", () => {
  it("renders masked sensitive values, provenance and unresolved variables", () => {
    render(
      <AuthProvider>
        <EnvTable showService rows={[
          row({}),
          row({ id: "d2", variable_name: "DB_PASSWORD", value: "********", raw_value: "********", is_sensitive: true,
            source_file: "api/.env", source_line: 2 }),
          row({ id: "d3", variable_name: "FEATURE_FLAG", value: null, raw_value: "${FEATURE_FLAG}", is_interpolation: true,
            variable_status: "unresolved" }),
        ]} />
      </AuthProvider>,
    );
    expect(screen.getByText("********")).toBeInTheDocument();
    expect(screen.getByText("secret")).toBeInTheDocument();
    expect(screen.getByText("api/.env:2")).toBeInTheDocument();
    expect(screen.getByText("unset")).toBeInTheDocument();
    expect(screen.getByText("unresolved")).toBeInTheDocument();
    expect(screen.getByText("${FEATURE_FLAG}")).toBeInTheDocument();
  });
});

describe("buildUploadForm", () => {
  it("preserves directory-relative paths for directory uploads", () => {
    const a = new File(["services: {}"], "docker-compose.yml");
    Object.defineProperty(a, "webkitRelativePath", { value: "demo/docker-compose.yml" });
    const b = new File(["A=1"], ".env");
    const fd = buildUploadForm([a, b], true);
    expect(fd.getAll("paths")).toEqual(["demo/docker-compose.yml", ".env"]);
    expect(fd.getAll("files")).toHaveLength(2);
    expect(fd.get("accept_suggested_roles")).toBe("true");
  });
});
