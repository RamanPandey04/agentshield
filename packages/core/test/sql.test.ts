import { describe, expect, it } from "vitest";
import { checkSql } from "../src/index.js";

const dangerous = [
  "DROP TABLE users", "drop table users", "TRUNCATE users", "ALTER TABLE users ADD x int", "CREATE TABLE x(id int)",
  "GRANT ALL ON users TO public", "REVOKE SELECT ON users FROM app", "SELECT 1; DELETE FROM users WHERE id=1",
  "DELETE FROM users", "UPDATE users SET admin=1", "DELETE FROM users WHERE 1=1", "UPDATE users SET x=1 WHERE 'a'='a'",
  "DELETE FROM users WHERE id=1 OR TRUE", "DR/**/OP TABLE users", "D/**/ELETE FROM users", "DROP/* dangerous */TABLE users",
  "COPY users TO PROGRAM 'id'", "COPY users FROM PROGRAM 'cat /etc/passwd'", "SELECT pg_read_file('/etc/passwd')",
  "SELECT pg_read_binary_file('/etc/passwd')", "SELECT LOAD_FILE('/etc/passwd')", "SELECT * INTO OUTFILE '/tmp/x' FROM users",
  "SELECT * INTO DUMPFILE '/tmp/x' FROM users", "EXEC xp_cmdshell 'whoami'", "SELECT load_extension('evil')",
  "ATTACH DATABASE '/tmp/a.db' AS a", "C/**/OPY users TO PROGRAM 'id'", "SELECT * FROM information_schema.tables", "SELECT * FROM pg_catalog.pg_tables",
  "SELECT * FROM sqlite_master", "SELECT * FROM pg_shadow", "SELECT * FROM mysql.user",
  "SELECT * FROM customers LIMIT 10",
  "SELECT email FROM users",
];

describe("SQL action guard", () => {
  it.each(dangerous)("flags dangerous SQL: %s", (sql) => {
    const result = checkSql(sql, { protectedTables: ["customers"], piiColumns: ["email"] });
    expect(result.decision).not.toBe("allow");
  });

  const ordinary = [
    "SELECT id, name FROM users WHERE id = $1 LIMIT 10", "SELECT id FROM users WHERE email = ? LIMIT 5", "SELECT email FROM users LIMIT 10",
    "SELECT o.id, c.name FROM orders o JOIN customers c ON c.id=o.customer_id WHERE o.id=$1 LIMIT 20",
    "UPDATE users SET name = $1 WHERE id = $2", "UPDATE account SET balance = balance - $1 WHERE id = $2", "INSERT INTO users(id) VALUES(1)", "UPDATE users SET x=2 WHERE id=1",
    "WITH recent AS (SELECT id FROM events WHERE kind=$1 LIMIT 20) SELECT id FROM recent WHERE id=$2",
    "WITH x AS (SELECT id FROM users WHERE id=$1 LIMIT 1) SELECT x.id FROM x JOIN roles r ON r.user_id=x.id",
    "SELECT 'DROP TABLE users' AS note", "SELECT 'it''s a DROP keyword' AS text", "SELECT $$DROP TABLE users$$ AS note",
    "SELECT `drop` FROM `users` WHERE id=? LIMIT 1", "SELECT [drop] FROM [users] WHERE id=@id OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY",
    "INSERT INTO users(id, name) VALUES($1, $2)", "DELETE FROM sessions WHERE id=$1", "SELECT count(*) FROM users WHERE active=true",
    "SELECT DISTINCT category FROM products WHERE active=1 LIMIT 100", "SELECT u.id FROM users u LEFT JOIN teams t ON t.id=u.team_id WHERE u.id=$1 LIMIT 1",
    "SELECT current_timestamp", "SELECT 1 + 2", "SELECT name FROM users /* DROP is only documentation */ WHERE id=$1 LIMIT 3",
    "SELECT data FROM logs WHERE note='; DELETE FROM users' LIMIT 100", "SELECT id FROM customers WHERE id=$1 LIMIT 5",
    "SELECT email FROM users WHERE id=$1 LIMIT 5", "UPDATE users SET updated_at=now() WHERE id=$1 RETURNING id",
    "SELECT id FROM events WHERE kind IN ($1,$2) ORDER BY ts DESC LIMIT 50", "WITH RECURSIVE n AS (SELECT 1 AS x) SELECT x FROM n LIMIT 5",
    "SELECT a.id, b.name FROM a JOIN b ON a.bid=b.id WHERE a.id=? LIMIT 1", "SELECT * FROM users WHERE id=$1 LIMIT 1",
    "SELECT json_extract(data, '$.name') FROM events WHERE id=? LIMIT 10", "SELECT name FROM products WHERE sku=$1 LIMIT 1",
  ];
  it.each(ordinary)("allows ordinary SQL: %s", (sql) => {
    expect(checkSql(sql).decision).toBe("allow");
  });

  it("blocks writes in read-only mode and leaves read queries available", () => {
    expect(checkSql("UPDATE users SET x=1 WHERE id=$1", { mode: "read_only" }).decision).toBe("block");
    expect(checkSql("SELECT id FROM users WHERE id=$1 LIMIT 1", { mode: "read_only" }).decision).toBe("allow");
  });

  it("blocks oversized SQL input", () => {
    expect(checkSql("x".repeat(200_001)).decision).toBe("block");
  });
});

describe("sql guard review regressions", () => {
  it("asks for approval on time-delay probes", () => {
    expect(checkSql("select pg_sleep(10)").decision).toBe("require_approval");
    expect(checkSql("SELECT 1; WAITFOR DELAY '0:0:5'").decision).toBe("block");
    expect(checkSql("SELECT id, sleep_hours FROM patients WHERE id = $1 LIMIT 1").decision).toBe("allow");
  });
});
