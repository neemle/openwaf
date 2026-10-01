using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace OpenWaf.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "allow_entries",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    Match = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Note = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_allow_entries", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "block_entries",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    SourceKey = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Source = table.Column<int>(type: "integer", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Reason = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    RedirectTo = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    LastStatusCode = table.Column<int>(type: "integer", nullable: true),
                    LastPath = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    LastUserAgent = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    LastCountryCode = table.Column<string>(type: "character varying(2)", maxLength: 2, nullable: true),
                    LastCity = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    LastRegion = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ConsecutiveRefusals = table.Column<int>(type: "integer", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_block_entries", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "country_rules",
                columns: table => new
                {
                    Code = table.Column<string>(type: "character varying(2)", maxLength: 2, nullable: false),
                    Name = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    IsAllowed = table.Column<bool>(type: "boolean", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_country_rules", x => x.Code);
                });

            migrationBuilder.CreateTable(
                name: "edge_alerts",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    SourceKey = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Kind = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Count = table.Column<int>(type: "integer", nullable: false),
                    LastStatusCode = table.Column<int>(type: "integer", nullable: true),
                    LastPath = table.Column<string>(type: "text", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    Detail = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_edge_alerts", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "policy_settings",
                columns: table => new
                {
                    Key = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Value = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_policy_settings", x => x.Key);
                });

            migrationBuilder.CreateTable(
                name: "source_observations",
                columns: table => new
                {
                    SourceKey = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    FirstSeenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastSeenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    MaxConsecutiveRefusals = table.Column<int>(type: "integer", nullable: false),
                    TotalRefusals = table.Column<int>(type: "integer", nullable: false),
                    TotalServerErrorStreak = table.Column<int>(type: "integer", nullable: false),
                    LastStatusCode = table.Column<int>(type: "integer", nullable: true),
                    LastPath = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    LastUserAgent = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    LastCountryCode = table.Column<string>(type: "character varying(2)", maxLength: 2, nullable: true),
                    LastCity = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    LastRegion = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_source_observations", x => x.SourceKey);
                });

            migrationBuilder.CreateIndex(
                name: "IX_allow_entries_Match",
                table: "allow_entries",
                column: "Match",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_block_entries_ExpiresAt",
                table: "block_entries",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_block_entries_SourceKey_Source",
                table: "block_entries",
                columns: new[] { "SourceKey", "Source" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_edge_alerts_CreatedAt",
                table: "edge_alerts",
                column: "CreatedAt");

            migrationBuilder.CreateIndex(
                name: "IX_source_observations_LastSeenAt",
                table: "source_observations",
                column: "LastSeenAt");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "allow_entries");

            migrationBuilder.DropTable(
                name: "block_entries");

            migrationBuilder.DropTable(
                name: "country_rules");

            migrationBuilder.DropTable(
                name: "edge_alerts");

            migrationBuilder.DropTable(
                name: "policy_settings");

            migrationBuilder.DropTable(
                name: "source_observations");
        }
    }
}
