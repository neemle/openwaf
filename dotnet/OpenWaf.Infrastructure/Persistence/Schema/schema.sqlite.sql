CREATE TABLE "alert_pushes" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_alert_pushes" PRIMARY KEY AUTOINCREMENT,
    "AlertId" INTEGER NOT NULL,
    "Kind" TEXT NOT NULL,
    "SourceKey" TEXT NOT NULL,
    "Count" INTEGER NOT NULL,
    "LastStatusCode" INTEGER NULL,
    "LastPath" TEXT NULL,
    "Detail" TEXT NOT NULL,
    "AlertCreatedAt" INTEGER NOT NULL,
    "Attempts" INTEGER NOT NULL,
    "CreatedAt" INTEGER NOT NULL,
    "NextAttemptAt" INTEGER NULL,
    "LastError" TEXT NULL,
    "PushedAt" INTEGER NULL,
    "GivenUpAt" INTEGER NULL,
    "ClaimedBy" TEXT NULL,
    "ClaimedAt" INTEGER NULL
);


CREATE TABLE "allow_entries" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_allow_entries" PRIMARY KEY AUTOINCREMENT,
    "Match" TEXT NOT NULL,
    "Note" TEXT NULL,
    "CreatedAt" INTEGER NOT NULL,
    "ExpiresAt" INTEGER NULL
);


CREATE TABLE "block_entries" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_block_entries" PRIMARY KEY AUTOINCREMENT,
    "SourceKey" TEXT NOT NULL,
    "Source" INTEGER NOT NULL,
    "CreatedAt" INTEGER NOT NULL,
    "ExpiresAt" INTEGER NULL,
    "Reason" TEXT NULL,
    "RedirectTo" TEXT NULL,
    "LastStatusCode" INTEGER NULL,
    "LastPath" TEXT NULL,
    "LastUserAgent" TEXT NULL,
    "LastCountryCode" TEXT NULL,
    "LastCity" TEXT NULL,
    "LastRegion" TEXT NULL,
    "ConsecutiveRefusals" INTEGER NULL
);


CREATE TABLE "config_changes" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_config_changes" PRIMARY KEY AUTOINCREMENT,
    "At" INTEGER NOT NULL,
    "Section" TEXT NOT NULL,
    "Action" TEXT NOT NULL,
    "Target" TEXT NOT NULL,
    "Detail" TEXT NULL,
    "Actor" TEXT NOT NULL
);


CREATE TABLE "country_rules" (
    "Code" TEXT NOT NULL CONSTRAINT "PK_country_rules" PRIMARY KEY,
    "Name" TEXT NULL,
    "IsAllowed" INTEGER NOT NULL,
    "UpdatedAt" INTEGER NOT NULL
);


CREATE TABLE "edge_alerts" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_edge_alerts" PRIMARY KEY AUTOINCREMENT,
    "SourceKey" TEXT NOT NULL,
    "Kind" TEXT NOT NULL,
    "Count" INTEGER NOT NULL,
    "LastStatusCode" INTEGER NULL,
    "LastPath" TEXT NULL,
    "CreatedAt" INTEGER NOT NULL,
    "Detail" TEXT NOT NULL
);


CREATE TABLE "network_bans" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_network_bans" PRIMARY KEY AUTOINCREMENT,
    "Match" TEXT NOT NULL,
    "CreatedAt" INTEGER NOT NULL,
    "ExpiresAt" INTEGER NULL,
    "Reason" TEXT NULL,
    "RedirectTo" TEXT NULL
);


CREATE TABLE "policy_settings" (
    "Key" TEXT NOT NULL CONSTRAINT "PK_policy_settings" PRIMARY KEY,
    "Value" TEXT NOT NULL,
    "UpdatedAt" INTEGER NOT NULL
);


CREATE TABLE "rate_rules" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_rate_rules" PRIMARY KEY AUTOINCREMENT,
    "Pattern" TEXT NOT NULL,
    "LimitPerWindow" INTEGER NOT NULL,
    "WindowSeconds" INTEGER NOT NULL,
    "Note" TEXT NULL,
    "CreatedAt" INTEGER NOT NULL,
    "ExpiresAt" INTEGER NULL
);


CREATE TABLE "request_rules" (
    "Id" INTEGER NOT NULL CONSTRAINT "PK_request_rules" PRIMARY KEY AUTOINCREMENT,
    "Pattern" TEXT NOT NULL,
    "Action" INTEGER NOT NULL,
    "Note" TEXT NULL,
    "CreatedAt" INTEGER NOT NULL,
    "ExpiresAt" INTEGER NULL
);


CREATE TABLE "source_observations" (
    "SourceKey" TEXT NOT NULL CONSTRAINT "PK_source_observations" PRIMARY KEY,
    "FirstSeenAt" INTEGER NOT NULL,
    "LastSeenAt" INTEGER NOT NULL,
    "MaxConsecutiveRefusals" INTEGER NOT NULL,
    "TotalRefusals" INTEGER NOT NULL,
    "TotalServerErrorStreak" INTEGER NOT NULL,
    "LastStatusCode" INTEGER NULL,
    "LastPath" TEXT NULL,
    "LastUserAgent" TEXT NULL,
    "LastCountryCode" TEXT NULL,
    "LastCity" TEXT NULL,
    "LastRegion" TEXT NULL
);


CREATE TABLE "source_streaks" (
    "SourceKey" TEXT NOT NULL CONSTRAINT "PK_source_streaks" PRIMARY KEY,
    "ConsecutiveRefusals" INTEGER NOT NULL,
    "MaxConsecutiveRefusals" INTEGER NOT NULL,
    "TotalRefusals" INTEGER NOT NULL,
    "ConsecutiveServerErrors" INTEGER NOT NULL,
    "MaxConsecutiveServerErrors" INTEGER NOT NULL,
    "LastAlertedRefusals" INTEGER NOT NULL,
    "LastAlertedServerErrors" INTEGER NOT NULL,
    "LastRefusalAt" INTEGER NULL,
    "LastSeenAt" INTEGER NOT NULL,
    "LastStatusCode" INTEGER NULL,
    "LastPath" TEXT NULL,
    "LastUserAgent" TEXT NULL,
    "LastCountryCode" TEXT NULL,
    "LastCity" TEXT NULL,
    "LastRegion" TEXT NULL,
    "Version" INTEGER NOT NULL
);


CREATE INDEX "IX_alert_pushes_AlertId" ON "alert_pushes" ("AlertId");


CREATE INDEX "IX_alert_pushes_PushedAt_GivenUpAt_NextAttemptAt" ON "alert_pushes" ("PushedAt", "GivenUpAt", "NextAttemptAt");


CREATE UNIQUE INDEX "IX_allow_entries_Match" ON "allow_entries" ("Match");


CREATE INDEX "IX_block_entries_ExpiresAt" ON "block_entries" ("ExpiresAt");


CREATE UNIQUE INDEX "IX_block_entries_SourceKey_Source" ON "block_entries" ("SourceKey", "Source");


CREATE INDEX "IX_config_changes_At" ON "config_changes" ("At");


CREATE INDEX "IX_config_changes_Section" ON "config_changes" ("Section");


CREATE INDEX "IX_edge_alerts_CreatedAt" ON "edge_alerts" ("CreatedAt");


CREATE INDEX "IX_network_bans_ExpiresAt" ON "network_bans" ("ExpiresAt");


CREATE UNIQUE INDEX "IX_network_bans_Match" ON "network_bans" ("Match");


CREATE INDEX "IX_rate_rules_ExpiresAt" ON "rate_rules" ("ExpiresAt");


CREATE INDEX "IX_rate_rules_Pattern" ON "rate_rules" ("Pattern");


CREATE INDEX "IX_request_rules_ExpiresAt" ON "request_rules" ("ExpiresAt");


CREATE INDEX "IX_request_rules_Pattern" ON "request_rules" ("Pattern");


CREATE INDEX "IX_source_observations_LastSeenAt" ON "source_observations" ("LastSeenAt");


CREATE INDEX "IX_source_streaks_LastSeenAt" ON "source_streaks" ("LastSeenAt");


