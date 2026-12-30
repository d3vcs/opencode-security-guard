import { test, expect } from "bun:test";
import { SecurityGuard } from "../security-guard";
test("blocks synthetic Bearer before execution", async () => {
 const hooks = await (SecurityGuard as any)();
 await expect(hooks["tool.execute.before"]({tool:"bash"},{args:{command:"echo Authorization: Bearer TOKEN_FICTICIO_TESTE_1234567890"}})).rejects.toThrow("Security Guard");
});
test("allows git status", async () => {
 const hooks = await (SecurityGuard as any)();
 await hooks["tool.execute.before"]({tool:"bash"},{args:{command:"git status"}});
});
test("redacts output", async () => {
 const hooks = await (SecurityGuard as any)();
 const result = {output:"Bearer TOKEN_FICTICIO_TESTE_1234567890",title:"test",metadata:{}};
 await hooks["tool.execute.after"]({},result);
 expect(result.output).toBe("[REDACTED_SECRET]");
});
