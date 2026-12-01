import { Exception } from "@c9up/flare";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { errors as webErrors } from "../../src/index.js";
import { errors as phoneErrors } from "../../src/index.rn.js";

describe("orbit-secure-store > errors", () => {
	it("exports the same namespace from the browser and the phone entry", () => {
		expect(phoneErrors).toBe(webErrors);
		const error = new webErrors.E_ORBIT_SECURE_STORE_AUTH_CANCELLED([
			"dismissed",
		]);
		expect(error).toBeInstanceOf(Exception);
		expect(error.code).toBe("E_ORBIT_SECURE_STORE_AUTH_CANCELLED");
		expect(error.status).toBe(500);
		expect(error.message).toBe("[orbit-secure-store] dismissed");
	});
});

describe("errors export", () => {
	it("is exported without an export namespace, which Metro's Babel preset does not compile", () => {
		// From the package root, where vitest runs: Vite rewrites
		// `new URL(…, import.meta.url)` into an asset URL.
		const sources = ts.sys.readDirectory(ts.sys.resolvePath("src"), [".ts"]);
		expect(sources.length).toBeGreaterThan(0);
		const offenders = sources.filter((file) =>
			/^\s*export\s*\*\s*as\s/m.test(ts.sys.readFile(file) ?? ""),
		);
		expect(offenders).toEqual([]);
	});
});
