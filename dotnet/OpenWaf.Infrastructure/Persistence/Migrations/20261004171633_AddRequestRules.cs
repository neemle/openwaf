using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace OpenWaf.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddRequestRules : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "request_rules",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    Pattern = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    Action = table.Column<int>(type: "integer", nullable: false),
                    Note = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_request_rules", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "source_streaks",
                columns: table => new
                {
                    SourceKey = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    ConsecutiveRefusals = table.Column<int>(type: "integer", nullable: false),
                    MaxConsecutiveRefusals = table.Column<int>(type: "integer", nullable: false),
                    TotalRefusals = table.Column<int>(type: "integer", nullable: false),
                    ConsecutiveServerErrors = table.Column<int>(type: "integer", nullable: false),
                    MaxConsecutiveServerErrors = table.Column<int>(type: "integer", nullable: false),
                    LastAlertedRefusals = table.Column<int>(type: "integer", nullable: false),
                    LastAlertedServerErrors = table.Column<int>(type: "integer", nullable: false),
                    LastRefusalAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LastSeenAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastStatusCode = table.Column<int>(type: "integer", nullable: true),
                    LastPath = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    LastUserAgent = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    LastCountryCode = table.Column<string>(type: "character varying(2)", maxLength: 2, nullable: true),
                    LastCity = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    LastRegion = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Version = table.Column<int>(type: "integer", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_source_streaks", x => x.SourceKey);
                });

            migrationBuilder.CreateIndex(
                name: "IX_request_rules_ExpiresAt",
                table: "request_rules",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_request_rules_Pattern",
                table: "request_rules",
                column: "Pattern");

            migrationBuilder.CreateIndex(
                name: "IX_source_streaks_LastSeenAt",
                table: "source_streaks",
                column: "LastSeenAt");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "request_rules");

            migrationBuilder.DropTable(
                name: "source_streaks");
        }
    }
}
