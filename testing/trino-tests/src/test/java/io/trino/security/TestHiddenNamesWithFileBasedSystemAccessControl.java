/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.trino.security;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import io.trino.Session;
import io.trino.connector.MockConnectorFactory;
import io.trino.connector.MockConnectorPlugin;
import io.trino.plugin.memory.MemoryPlugin;
import io.trino.spi.connector.ConnectorMaterializedViewDefinition;
import io.trino.spi.connector.MaterializedViewFreshness;
import io.trino.spi.connector.SchemaTableName;
import io.trino.spi.security.Identity;
import io.trino.spi.security.SelectedRole;
import io.trino.testing.AbstractTestQueryFramework;
import io.trino.testing.DistributedQueryRunner;
import io.trino.testing.QueryRunner;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import static com.google.common.io.Resources.getResource;
import static io.trino.plugin.base.security.FileBasedAccessControlConfig.SECURITY_CONFIG_FILE;
import static io.trino.spi.connector.MaterializedViewFreshness.Freshness.STALE;
import static io.trino.spi.security.SelectedRole.Type.ROLE;
import static io.trino.spi.type.BigintType.BIGINT;
import static io.trino.testing.TestingSession.testSessionBuilder;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * A caller who cannot see a table, schema or catalog gets the same answer whether it exists or
 * not, for every statement that names it. Without that, TABLE_NOT_FOUND, SCHEMA_NOT_FOUND,
 * CATALOG_NOT_FOUND, "already exists" and IF EXISTS successes tell another tenant which names exist.
 */
public class TestHiddenNamesWithFileBasedSystemAccessControl
        extends AbstractTestQueryFramework
{
    private static final Session ALICE = user("alice");
    private static final Session BOB = user("bob");
    private static final Session CAROL = user("carol");

    private static final String EXISTING_TABLE = "memory.alice_fs.t";
    private static final String MISSING_TABLE = "memory.alice_fs.missing";
    private static final String TABLE_IN_MISSING_SCHEMA = "memory.missing_fs.t";
    private static final String EXISTING_VIEW = "memory.alice_fs.v";
    // bob holds nothing in carol_fs; alice_fs is visible to him through the shared table
    private static final String EXISTING_SCHEMA = "memory.carol_fs";
    private static final String MISSING_SCHEMA = "memory.missing_fs";
    private static final String TABLE_IN_HIDDEN_CATALOG = "private_alice.s.t";
    private static final String TABLE_IN_MISSING_CATALOG = "missing_catalog.s.t";

    private static final List<String> TABLE_STATEMENTS = List.of(
            "SELECT * FROM %s",
            "SELECT missing_column FROM %s",
            "SELECT * FROM (SELECT 1) CROSS JOIN %s",
            "WITH w AS (SELECT * FROM %s) SELECT * FROM w",
            "EXPLAIN SELECT * FROM %s",
            "INSERT INTO %s VALUES (1, 'a')",
            "DELETE FROM %s",
            "UPDATE %s SET x = 'b'",
            "MERGE INTO %s t USING (VALUES 1) s(id) ON t.id = s.id WHEN MATCHED THEN DELETE",
            "ANALYZE %s",
            "ALTER TABLE %s EXECUTE optimize",
            "SHOW COLUMNS FROM %s",
            "DESCRIBE %s",
            "SHOW CREATE TABLE %s",
            "SHOW CREATE VIEW %s",
            "SHOW CREATE MATERIALIZED VIEW %s",
            "SHOW GRANTS ON TABLE %s",
            "SHOW STATS FOR %s",
            "DROP TABLE %s",
            "DROP TABLE IF EXISTS %s",
            "DROP VIEW %s",
            "DROP VIEW IF EXISTS %s",
            "DROP MATERIALIZED VIEW IF EXISTS %s",
            "TRUNCATE TABLE %s",
            "ALTER TABLE %s RENAME TO memory.bob_fs.renamed",
            "ALTER TABLE IF EXISTS %s RENAME TO memory.bob_fs.renamed",
            "ALTER TABLE memory.bob_fs.own RENAME TO %s",
            "ALTER TABLE %s ADD COLUMN y bigint",
            "ALTER TABLE %s DROP COLUMN x",
            "ALTER TABLE %s RENAME COLUMN x TO y",
            "ALTER TABLE %s ALTER COLUMN x SET DATA TYPE varchar(10)",
            "ALTER TABLE %s SET AUTHORIZATION bob",
            "ALTER VIEW %s RENAME TO memory.bob_fs.renamed_view",
            "ALTER VIEW %s SET AUTHORIZATION bob",
            "COMMENT ON TABLE %s IS 'c'",
            "COMMENT ON VIEW %s IS 'c'",
            "COMMENT ON COLUMN %s.x IS 'c'",
            "CREATE TABLE %s (id bigint)",
            "CREATE TABLE IF NOT EXISTS %s (id bigint)",
            "CREATE TABLE %s AS SELECT 1 a",
            "CREATE TABLE IF NOT EXISTS %s AS SELECT 1 a",
            "CREATE VIEW %s AS SELECT 1 a",
            "CREATE OR REPLACE VIEW %s AS SELECT 1 a",
            "GRANT SELECT ON %s TO bob",
            "REVOKE SELECT ON %s FROM bob",
            "DENY SELECT ON %s TO bob");

    private static final List<String> SCHEMA_STATEMENTS = List.of(
            "SHOW TABLES FROM %s",
            "SHOW CREATE SCHEMA %s",
            "CREATE SCHEMA %s",
            "CREATE SCHEMA IF NOT EXISTS %s",
            "DROP SCHEMA %s",
            "DROP SCHEMA IF EXISTS %s",
            "ALTER SCHEMA %s RENAME TO bob_fs2",
            "ALTER SCHEMA %s SET AUTHORIZATION bob",
            "USE %s");

    @Override
    protected QueryRunner createQueryRunner()
            throws Exception
    {
        String rules = new File(getResource("file-based-system-access-hidden-names.json").toURI()).getPath();
        QueryRunner queryRunner = DistributedQueryRunner.builder(testSessionBuilder()
                        .setCatalog(Optional.empty())
                        .setSchema(Optional.empty())
                        .build())
                .setWorkerCount(0)
                .setSystemAccessControl("file", Map.of(SECURITY_CONFIG_FILE, rules))
                .build();
        queryRunner.installPlugin(new MemoryPlugin());
        SchemaTableName materializedView = new SchemaTableName("alice_fs", "mv");
        queryRunner.installPlugin(new MockConnectorPlugin(MockConnectorFactory.builder()
                .withGetMaterializedViews((_, _) -> ImmutableMap.of(materializedView, new ConnectorMaterializedViewDefinition(
                        "SELECT id FROM memory.alice_fs.t",
                        Optional.empty(),
                        Optional.empty(),
                        Optional.empty(),
                        ImmutableList.of(new ConnectorMaterializedViewDefinition.Column("id", BIGINT.getTypeId(), Optional.empty())),
                        Optional.of(Duration.ZERO),
                        Optional.empty(),
                        Optional.empty(),
                        Optional.of("alice"),
                        ImmutableList.of())))
                .withGetMaterializedViewsFreshness((_, _) -> new MaterializedViewFreshness(STALE, Optional.empty()))
                .build()));
        queryRunner.createCatalog("mockcat", "mock", Map.of());
        queryRunner.createCatalog("memory", "memory", Map.of());
        queryRunner.createCatalog("private_alice", "memory", Map.of());

        queryRunner.execute(ALICE, "CREATE SCHEMA memory.alice_fs");
        queryRunner.execute(ALICE, "CREATE TABLE memory.alice_fs.t (id bigint, x varchar)");
        queryRunner.execute(ALICE, "INSERT INTO memory.alice_fs.t VALUES (1, 'a')");
        queryRunner.execute(ALICE, "CREATE TABLE memory.alice_fs.shared_t AS SELECT 7 id");
        queryRunner.execute(ALICE, "CREATE VIEW memory.alice_fs.v AS SELECT id FROM memory.alice_fs.t");
        queryRunner.execute(ALICE, "CREATE VIEW memory.alice_fs.shared_v SECURITY DEFINER AS SELECT id FROM memory.alice_fs.t");
        queryRunner.execute(ALICE, "CREATE SCHEMA private_alice.s");
        queryRunner.execute(ALICE, "CREATE TABLE private_alice.s.t (id bigint)");
        queryRunner.execute(CAROL, "CREATE SCHEMA memory.carol_fs");
        queryRunner.execute(CAROL, "CREATE TABLE memory.carol_fs.t (id bigint)");
        queryRunner.execute(BOB, "CREATE SCHEMA memory.bob_fs");
        queryRunner.execute(BOB, "CREATE TABLE memory.bob_fs.own (id bigint)");
        return queryRunner;
    }

    @Test
    public void testTableExistenceIsHidden()
    {
        for (String statement : TABLE_STATEMENTS) {
            assertSameDenial(statement, EXISTING_TABLE, MISSING_TABLE);
            assertSameDenial(statement, EXISTING_TABLE, TABLE_IN_MISSING_SCHEMA);
            assertSameDenial(statement, EXISTING_VIEW, MISSING_TABLE);
            assertSameDenial(statement, TABLE_IN_HIDDEN_CATALOG, TABLE_IN_MISSING_CATALOG);
        }
    }

    @Test
    public void testSchemaExistenceIsHidden()
    {
        for (String statement : SCHEMA_STATEMENTS) {
            assertSameDenial(statement, EXISTING_SCHEMA, MISSING_SCHEMA);
            assertSameDenial(statement, "private_alice.s", "missing_catalog.s");
        }
    }

    @Test
    public void testCatalogExistenceIsHidden()
    {
        // a table function in a catalog the caller cannot see resolves like one in a missing catalog
        assertSameFailure("SELECT * FROM TABLE(%s.system.query(query => 'SELECT 1'))", "private_alice", "missing_catalog");
        assertSameDenial("SET SESSION %s.some_property = 'x'", "private_alice", "missing_catalog");
        assertSameDenial("RESET SESSION %s.some_property", "private_alice", "missing_catalog");
        assertSameDenial("CALL %s.system.some_procedure()", "private_alice", "missing_catalog");
        assertSameDenial("SHOW SCHEMAS FROM %s", "private_alice", "missing_catalog");
        assertSameDenial("SET PATH %s.s", "private_alice", "missing_catalog");
        assertSameDenial("DROP ROLE r IN %s", "private_alice", "missing_catalog");
        assertSameDenial("SHOW ROLES FROM %s", "private_alice", "missing_catalog");
        assertSameDenial("SHOW CURRENT ROLES FROM %s", "private_alice", "missing_catalog");
        assertSameDenial("SHOW ROLE GRANTS FROM %s", "private_alice", "missing_catalog");
    }

    @Test
    public void testCatalogExistenceIsHiddenFromSessionHeaders()
    {
        // X-Trino-Session <catalog>.<property> and X-Trino-Role <catalog>=ROLE{r} name a catalog on any query
        assertSameSessionDenial(catalog -> testSessionBuilder()
                .setCatalog(Optional.empty())
                .setSchema(Optional.empty())
                .setIdentity(Identity.ofUser("bob"))
                .setCatalogSessionProperty(catalog, "some_property", "x")
                .build());
        assertSameSessionDenial(catalog -> testSessionBuilder()
                .setCatalog(Optional.empty())
                .setSchema(Optional.empty())
                .setIdentity(Identity.forUser("bob").withConnectorRole(catalog, new SelectedRole(ROLE, Optional.of("r"))).build())
                .build());
    }

    @Test
    public void testViewsRunAsTheirOwnerForAVisibleReader()
    {
        // bob may read both; each reads alice's table with alice's rights, which bob cannot see
        assertQuery(BOB, "SELECT id FROM memory.alice_fs.shared_v", "VALUES 1");
        assertQuery(BOB, "SELECT id FROM mockcat.alice_fs.mv", "VALUES 1");
    }

    @Test
    public void testVisibleNamesKeepTheirAnswers()
    {
        assertQuery(BOB, "SELECT id FROM memory.alice_fs.shared_t", "VALUES 7");
        assertQueryFails(BOB, "SELECT * FROM memory.bob_fs.missing", "line 1:15: Table 'memory.bob_fs.missing' does not exist");
        assertQueryFails(ALICE, "SELECT * FROM memory.alice_fs.missing", "line 1:15: Table 'memory.alice_fs.missing' does not exist");
        assertQueryFails(ALICE, "SELECT missing_column FROM memory.alice_fs.t", ".*Column 'missing_column' cannot be resolved");
        assertQueryFails(ALICE, "DROP TABLE memory.alice_fs.missing", ".*Table 'memory.alice_fs.missing' does not exist");
        assertQueryFails(ALICE, "CREATE TABLE memory.alice_fs.t (id bigint)", ".*Table 'memory.alice_fs.t' already exists");
        assertQueryFails(ALICE, "SELECT * FROM private_alice.s.missing", "line 1:15: Table 'private_alice.s.missing' does not exist");
        assertQuery(ALICE, "SELECT id FROM memory.alice_fs.v", "VALUES 1");
        assertQuery(BOB, "SELECT table_name FROM memory.information_schema.tables WHERE table_schema = 'alice_fs'", "VALUES 'shared_t', 'shared_v'");
        assertQuery(BOB, "SELECT table_name FROM system.jdbc.tables WHERE table_schem = 'alice_fs'", "VALUES 'shared_t', 'shared_v'");
        // a hidden name its caller may create: the owner of a schema names a table their listings will hide
        assertUpdate(ALICE, "CREATE TABLE memory.alice_fs.created_hidden (id bigint)");
        assertUpdate(ALICE, "DROP TABLE memory.alice_fs.created_hidden");
    }

    private void assertSameDenial(String statement, String existingName, String missingName)
    {
        String existing = assertSameFailure(statement, existingName, missingName);
        assertThat(existing)
                .describedAs("%s on %s", statement, existingName)
                .startsWith("Access Denied: ");
    }

    private String assertSameFailure(String statement, String existingName, String missingName)
    {
        String existing = normalize(failureMessage(statement.formatted(existingName)), existingName);
        String missing = normalize(failureMessage(statement.formatted(missingName)), missingName);
        assertThat(missing)
                .describedAs("%s on %s, compared with %s", statement, missingName, existingName)
                .isEqualTo(existing);
        return existing;
    }

    // the message may name the whole object or only its catalog
    private static String normalize(String message, String name)
    {
        return message.replace(name, "<name>").replace(name.split("\\.")[0], "<catalog>");
    }

    private void assertSameSessionDenial(Function<String, Session> sessionFor)
    {
        String existing = normalize(failureMessage(sessionFor.apply("private_alice"), "SELECT 1"), "private_alice");
        String missing = normalize(failureMessage(sessionFor.apply("missing_catalog"), "SELECT 1"), "missing_catalog");
        assertThat(missing).isEqualTo(existing);
        assertThat(existing).startsWith("Access Denied: ");
    }

    private String failureMessage(String sql)
    {
        return failureMessage(BOB, sql);
    }

    private String failureMessage(Session session, String sql)
    {
        try {
            getQueryRunner().execute(session, sql);
        }
        catch (RuntimeException e) {
            return e.getMessage();
        }
        throw new AssertionError("Query succeeded for " + session.getUser() + ": " + sql);
    }

    private static Session user(String name)
    {
        return testSessionBuilder()
                .setCatalog(Optional.empty())
                .setSchema(Optional.empty())
                .setIdentity(Identity.ofUser(name))
                .build();
    }
}
