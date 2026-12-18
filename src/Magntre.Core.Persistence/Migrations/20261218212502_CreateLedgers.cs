using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Magntre.Core.Persistence.Migrations;

public partial class _20261218212502_CreateLedgers : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            CREATE FUNCTION current_tenant_id() RETURNS uuid
            LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
            DECLARE
                tenant uuid := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
            BEGIN
                IF tenant IS NULL THEN
                    RAISE EXCEPTION 'app.tenant_id is not set';
                END IF;
                RETURN tenant;
            END
            $$;
            REVOKE ALL ON FUNCTION current_tenant_id() FROM PUBLIC;
            GRANT EXECUTE ON FUNCTION current_tenant_id() TO magntre_server;
            GRANT SELECT ON "__EFMigrationsHistory" TO magntre_server;
            """);

        migrationBuilder.CreateTable(
            name: "ledgers",
            columns: table => new
            {
                tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                id = table.Column<Guid>(type: "uuid", nullable: false),
                created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_ledgers", x => new { x.tenant_id, x.id });
            });

        migrationBuilder.Sql("""
            ALTER TABLE ledgers ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ledgers FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_isolation ON ledgers
                USING (tenant_id = (SELECT current_tenant_id()))
                WITH CHECK (tenant_id = (SELECT current_tenant_id()));
            GRANT SELECT, INSERT ON ledgers TO magntre_server;
            """);
    }
}
