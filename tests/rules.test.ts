import { describe, expect, it } from "vitest";
import {
  classifyPathSource,
  maskSecret,
  scanText,
  secretFingerprint,
  shannonEntropy,
} from "../src/index.js";
import { BUILTIN_RULES, filterRules, summarizeRules } from "../src/rules.js";

// Assemble synthetic values dynamically so push-protection scanners never confuse fixtures with live keys.
const FIXTURES = {
  anthropic: ["sk-ant", "api03", "MockUnitTestSecretKey0123456789AbCd"].join("-"),
  openaiProj: ["sk", "proj", "MockUnitTestOpenAIKey0123456789AbCd"].join("-"),
  openaiLegacy: ["sk", "0123456789abcdefghijT3BlbkFJabcdefghij0123456789"].join("-"),
  gemini: ["AIza", "SyMockGeminiKey0123456789abcdefghij"].join(""),
  hf: ["hf", "MockUnitTestHuggingFace0123456789Ab"].join("_"),
  groq: ["gsk", "MockUnitTestGroqSecret0123456789abcdefghij"].join("_"),
  openrouter: ["sk-or-v1", "0123456789abcdef".repeat(4)].join("-"),
  pplx: ["pplx", "MockUnitTestPerplexitySecret0123456789Ab"].join("-"),
  replicate: ["r8", "MockUnitTestReplicate0123456789abcde"].join("_"),
  xai: ["xai", "MockUnitTestXaiGrokSecret0123456789abcdef01"].join("-"),
  awsAccess: ["AKIA", "7A9B2C4D6E8F1G3H"].join(""),
  awsSecret: ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYMockSecret"].join("/"),
  ghPat: ["ghp", "MockUnitTestGitHubToken0123456789abcdef"].join("_"),
  gitlabPat: ["glpat", "MockUnitTestGitLab012345"].join("-"),
  slackTok: ["xoxb", "123456789012", "987654321298", "MockSlackToken9988"].join("-"),
  slackHook: [
    "https://hooks.slack.com/services/",
    "T94A82B19/",
    "B73C19D42/",
    "MockWebhookSecretA1b2C3d4",
  ].join(""),
  stripeLive: ["sk", "live", "MockUnitTestStripeKey01234567"].join("_"),
  npmTok: ["npm", "MockUnitTestNpmTok0123456789abcdefgh"].join("_"),
  pypiTok: ["pypi", "AgEIcHlwaS5vcmcMockPypiPayload0123456789abcdef0123456789"].join("-"),
  supabaseTok: ["sbp", "0123456789abcdef0123456789abcdef01234567"].join("_"),
  linearKey: ["lin_api", "MockUnitTestLinearKey0123456789abcdef012"].join("_"),
  sendgrid: ["SG", "MockUnitTestPartOne012", "MockUnitTestPartTwo0123456789abcdef01"].join("."),
  telegram: "123456789:AAMockUnitTestTelegramBotSecret0123",
  discordHook: [
    "https://discord.com/api/webhooks/",
    "123456789012345678/",
    "MockUnitTestDiscordWebhookSecret0123456789abcdefghijklmnopqr",
  ].join(""),
  doppler: ["dp.st", "prd", "MockUnitTestDopplerToken0123456789"].join("."),
  vault: ["hvs", "MockUnitTestVaultToken01234567"].join("."),
  postman: ["PMAK", "0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01"].join("-"),
  cfTok: "MockCloudflareToken0123456789abcdefghijk",
  fireworks: ["fw", "MockFireworksSecretKey0123456789"].join("_"),
  tavily: ["tvly", "dev", "MockTavilyAgentSearch0123456789Ab"].join("-"),
  resend: ["re", "MockResendEmailSecretKey0123456789"].join("_"),
  vercel: "MockVercelTokenValue9876",
  databricks: ["dapi", "0123456789abcdef0123456789abcdef", "-2"].join(""),
  sentry: ["sntryu", "0123456789abcdef".repeat(4)].join("_"),
  cohere: ["MockCohere", "SecretKey", "0123456789AbCdEfGhIj1"].join(""),
  mistral: ["MockMistral", "SecretKey", "0123456789Ab"].join(""),
  deepgram: `${"0123456789abcdef".repeat(2)}01234567`,
  planetscale: ["pscale", "pw", "MockPlanetScaleDbPass0123456789abcdef"].join("_"),
  neon: ["napi", "MockNeonPostgresApiKey0123456789abcdef0123456789AbCd"].join("_"),
  supabaseSecret: ["sb", "secret", "MockSupabaseSecretKey0123456789AbCdEf"].join("_"),
  flyio: ["fo1", "MockFlyIoDeployToken0123456789AbCdEfGh"].join("_"),
  linearWh: ["lin", "wh", "MockLinearWebhookSecret0123456789AbCd"].join("_"),
  doPat: ["dop", "v1", "0123456789abcdef".repeat(4)].join("_"),
  azureStorage: [
    "DefaultEndpointsProtocol=https;AccountName=demo;",
    "AccountKey=",
    "MockAzureStorageKey",
    "0123456789ABCDEFGHIJK==",
    ";EndpointSuffix=core.windows.net",
  ].join(""),
  shopifyTok: ["shpat", "0123456789abcdef0123456789abcdef"].join("_"),
  pulumiTok: ["pul", "0123456789abcdef0123456789abcdef01234567"].join("-"),
  grafanaTok: ["glsa", "MockGrafanaServiceAccount0123456", "a1b2c3d4"].join("_"),
  algoliaKey: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  postmarkTok: ["a1b2c3d4", "e5f6", "4789", "8abc", "def012345678"].join("-"),
  circleCiTok: ["ccpat", "MockCircleCiPersonalToken0123456789"].join("_"),
  figmaTok: ["figd", "MockFigmaPersonalAccessToken0123456789"].join("_"),
  notionTok: ["ntn", "MockNotionInternalIntegrationToken0123456789Ab"].join("_"),
  buildkiteTok: ["bkua", `${"0123456789abcdef".repeat(2)}01234567`].join("_"),
  tailscaleKey: ["tskey", "auth", "kMockTailscaleKey-0123456789Ab"].join("-"),
  langsmithKey: ["lsv2", "pt", "0123456789abcdef0123456789abcdef", "9a1b2c3d4e"].join("_"),
  wandbKey: ["wandb", "v1", "MockWeightsBiasesKey0123456789Ab"].join("_"),
  honeycombKey: ["hcaik", "0123456789abcdefghjkmnpqrstuvw"].join("_"),
  oktaTok: "00MockOktaApiTokenValue0123456789AbCdEfG12",
  newRelicKey: ["NRAK", "0123456789ABCDEFGHJKLMNPQRS"].join("-"),
  elevenLabsKey: ["sk", "0123456789abcdef0123456789abcdef0123456789abcdef"].join("_"),
  hubspotPat: ["pat", "na1", "a1b2c3d4", "e5f6", "4789", "abcd", "0123456789ef"].join("-"),
  airtablePat: ["patAbCdEf01234567", "0123456789abcdef".repeat(4)].join("."),
  clickupTok: ["pk", "12345678", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6"].join("_"),
  asanaPat: ["1/1204958172635401", "a1b2c3d4e5f60718293a4b5c6d7e8f90"].join(":"),
  voyageKey: ["pa", "MockVoyageAiKeyValue0123456789AbCdEfGh"].join("-"),
  twilioKey: ["SK", "a1b2c3d4e5f60718293a4b5c6d7e8f90"].join(""),
  mailgunKey: ["key", "a1b2c3d4e5f60718293a4b5c6d7e8f90"].join("-"),
  launchDarklyKey: ["sdk", "a1b2c3d4", "e5f6", "4789", "abcd", "0123456789ef"].join("-"),
  squareTok: ["sq0atp", "MockSquareTok012345678"].join("-"),
  cerebrasKey: ["csk", "MockCerebrasKeyValue0123456789AbCdEfGhIjKlMnOpQr"].join("-"),
  sourcegraphTok: ["sgp", "a1b2c3d4e5f60718", "0123456789abcdef0123456789abcdef01234567"].join("_"),
  ageKey: [
    "AGE",
    "SECRET",
    "KEY",
    `1${"QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"}QPZRY9X8GF2TVDW0S3JN54KHCE`,
  ].join("-"),
  sonarqubeTok: ["squ", "0123456789abcdef0123456789abcdef01234567"].join("_"),
  mapboxTok: ["sk.eyJMockMapboxPayload0123456789", "MockMapboxSig0123456789"].join("."),
  heliconeKey: ["sk", "helicone", "a1b2c3d", "e4f5g6h", "i7j8k9l", "m0n1o2p"].join("-"),
  langfuseKey: ["sk", "lf", "a1b2c3d4", "e5f6", "4789", "abcd", "0123456789ef"].join("-"),
  firecrawlKey: ["fc", "a1b2c3d4e5f60718293a4b5c6d7e8f90"].join("-"),
  browserbaseKey: ["bb", "live", "MockBrowserbaseKey0123456789AbCd"].join("_"),
  apifyTok: ["apify", "api", "MockApifyTokenValue0123456789AbCdEf1"].join("_"),
  polarTok: ["polar", "pat", "MockPolarToken0123456789AbCdEfGhIj12"].join("_"),
  inngestKey: ["signkey", "prod", "a1b2c3d4e5f60718".repeat(4)].join("-"),
  triggerKey: ["tr", "prod", "MockTriggerSecret0123456"].join("_"),
  axiomTok: ["xaat", "a1b2c3d4", "e5f6", "4789", "abcd", "0123456789ef"].join("-"),
  unkeyRoot: ["unkey", "MockUnkeyRoot0123456789AbCdEf"].join("_"),
  jwt: ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ1c2VyXzEyMyJ9", "MockJwtSignature0123456789"].join("."),
  pemHeader: ["-----BEGIN ", "RSA PRIVATE KEY", "-----"].join(""),
};

describe("BUILTIN_RULES, masking, entropy & classification", () => {
  it("exports 222 unique detection rules", () => {
    expect(BUILTIN_RULES.length).toBe(222);
    expect(new Set(BUILTIN_RULES.map((r) => r.id)).size).toBe(222);
  });

  it("masks short, medium, and long secrets without exposing full tokens", () => {
    expect(maskSecret("short")).toBe("****");
    expect(maskSecret("12345678")).toBe("****");
    expect(maskSecret("abcd1234ef")).toBe("abc****4ef");
    const masked = maskSecret(FIXTURES.anthropic);
    expect(masked).toContain("****");
    expect(masked).not.toContain("MockUnitTest");
    expect(masked.length).toBeLessThan(20);
  });

  it("produces deterministic 12-char fingerprints per rule and secret", () => {
    const a = secretFingerprint("anthropic-api-key", FIXTURES.anthropic);
    const b = secretFingerprint("anthropic-api-key", FIXTURES.anthropic);
    const c = secretFingerprint("openai-api-key", FIXTURES.anthropic);
    expect(a).toHaveLength(12);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
  });

  it("computes Shannon entropy accurately for uniform vs random strings", () => {
    expect(shannonEntropy("")).toBe(0);
    expect(shannonEntropy("aaaaaaaaaa")).toBe(0);
    expect(shannonEntropy(FIXTURES.anthropic)).toBeGreaterThan(3.5);
  });

  it("detects every AI & LLM provider token without emitting plaintext", () => {
    const sample = [
      `ANTHROPIC=${FIXTURES.anthropic}`,
      `OPENAI=${FIXTURES.openaiProj}`,
      `LEGACY=${FIXTURES.openaiLegacy}`,
      `GEMINI=${FIXTURES.gemini}`,
      `HF=${FIXTURES.hf}`,
      `GROQ=${FIXTURES.groq}`,
      `OR=${FIXTURES.openrouter}`,
      `PPLX=${FIXTURES.pplx}`,
      `REP=${FIXTURES.replicate}`,
      `XAI=${FIXTURES.xai}`,
    ].join("\n");

    const findings = scanText(sample, { file: "session.jsonl", source: "claude-code" });
    const ids = new Set(findings.map((f) => f.id));
    for (const id of [
      "anthropic-api-key",
      "openai-api-key",
      "google-gemini-key",
      "huggingface-token",
      "groq-api-key",
      "openrouter-api-key",
      "perplexity-api-key",
      "replicate-api-token",
      "xai-api-key",
    ]) {
      expect(ids.has(id)).toBe(true);
    }

    const dumped = JSON.stringify(findings);
    for (const raw of [FIXTURES.anthropic, FIXTURES.openaiProj, FIXTURES.gemini, FIXTURES.groq]) {
      expect(dumped).not.toContain(raw);
    }
  });

  it("detects cloud, VCS, SaaS, and infra secrets", () => {
    const sample = [
      `AWS_ACCESS_KEY_ID=${FIXTURES.awsAccess}`,
      `AWS_SECRET_ACCESS_KEY=${FIXTURES.awsSecret}`,
      `GH=${FIXTURES.ghPat}`,
      `GL=${FIXTURES.gitlabPat}`,
      `SL=${FIXTURES.slackTok}`,
      `SLW=${FIXTURES.slackHook}`,
      `ST=${FIXTURES.stripeLive}`,
      `NPM=${FIXTURES.npmTok}`,
      `PYPI=${FIXTURES.pypiTok}`,
      `SUP=${FIXTURES.supabaseTok}`,
      `LIN=${FIXTURES.linearKey}`,
      `SG=${FIXTURES.sendgrid}`,
      `TG=${FIXTURES.telegram}`,
      `DC=${FIXTURES.discordHook}`,
      `DP=${FIXTURES.doppler}`,
      `VA=${FIXTURES.vault}`,
      `PM=${FIXTURES.postman}`,
      `CLOUDFLARE_API_TOKEN="${FIXTURES.cfTok}"`,
      `SHOPIFY=${FIXTURES.shopifyTok}`,
      `PULUMI=${FIXTURES.pulumiTok}`,
      `GRAFANA=${FIXTURES.grafanaTok}`,
      `ALGOLIA_ADMIN_KEY="${FIXTURES.algoliaKey}"`,
      `POSTMARK_SERVER_TOKEN="${FIXTURES.postmarkTok}"`,
      `CIRCLECI=${FIXTURES.circleCiTok}`,
      `FIGMA=${FIXTURES.figmaTok}`,
      `NOTION=${FIXTURES.notionTok}`,
      `BUILDKITE=${FIXTURES.buildkiteTok}`,
      `TAILSCALE=${FIXTURES.tailscaleKey}`,
      `LANGSMITH=${FIXTURES.langsmithKey}`,
      `WANDB=${FIXTURES.wandbKey}`,
      `HONEYCOMB=${FIXTURES.honeycombKey}`,
      `OKTA_API_TOKEN="${FIXTURES.oktaTok}"`,
      `NEWRELIC=${FIXTURES.newRelicKey}`,
      `DB="postgres://admin:ProdPass9876!@db.internal:5432/app"`,
      `AUTH="Authorization: Bearer ${FIXTURES.jwt}"`,
      FIXTURES.pemHeader,
    ].join("\n");

    const findings = scanText(sample, { file: "transcript.jsonl", source: "codex" });
    const ids = new Set(findings.map((f) => f.id));

    const expected = [
      "aws-access-key-id",
      "aws-secret-access-key",
      "github-pat",
      "gitlab-pat",
      "slack-token",
      "slack-webhook",
      "stripe-live-key",
      "npm-access-token",
      "pypi-upload-token",
      "supabase-access-token",
      "shopify-access-token",
      "pulumi-access-token",
      "grafana-service-token",
      "algolia-admin-key",
      "postmark-server-token",
      "circleci-personal-token",
      "figma-pat",
      "notion-integration-token",
      "buildkite-agent-token",
      "tailscale-auth-key",
      "langsmith-api-key",
      "wandb-api-key",
      "honeycomb-api-key",
      "okta-api-token",
      "newrelic-user-key",
      "linear-api-key",
      "sendgrid-api-key",
      "telegram-bot-token",
      "discord-webhook",
      "doppler-service-token",
      "vault-token",
      "postman-api-key",
      "cloudflare-api-token",
      "database-connection-uri",
      "jwt-bearer-token",
      "private-key-pem",
    ];
    expect(expected.filter((id) => !ids.has(id))).toEqual([]);
  });

  it.each([
    ["anthropic-api-key", FIXTURES.anthropic],
    ["openai-api-key", FIXTURES.openaiProj],
    ["google-gemini-key", FIXTURES.gemini],
    ["github-pat", FIXTURES.ghPat],
    ["stripe-live-key", FIXTURES.stripeLive],
    ["slack-token", FIXTURES.slackTok],
    ["supabase-access-token", FIXTURES.supabaseTok],
    ["linear-api-key", FIXTURES.linearKey],
    ["sendgrid-api-key", FIXTURES.sendgrid],
    ["telegram-bot-token", FIXTURES.telegram],
    ["doppler-service-token", FIXTURES.doppler],
    ["vault-token", FIXTURES.vault],
    ["postman-api-key", FIXTURES.postman],
    ["npm-access-token", FIXTURES.npmTok],
    ["pypi-upload-token", FIXTURES.pypiTok],
    ["huggingface-token", FIXTURES.hf],
    ["groq-api-key", FIXTURES.groq],
    ["openrouter-api-key", FIXTURES.openrouter],
    ["perplexity-api-key", FIXTURES.pplx],
    ["replicate-api-token", FIXTURES.replicate],
    ["xai-api-key", FIXTURES.xai],
    ["fireworks-api-key", FIXTURES.fireworks],
    ["tavily-api-key", FIXTURES.tavily],
    ["resend-api-key", FIXTURES.resend],
    ["databricks-pat", FIXTURES.databricks],
    ["sentry-auth-token", FIXTURES.sentry],
    ["planetscale-password", FIXTURES.planetscale],
    ["neon-api-key", FIXTURES.neon],
    ["supabase-secret-key", FIXTURES.supabaseSecret],
    ["flyio-api-token", FIXTURES.flyio],
    ["linear-webhook-secret", FIXTURES.linearWh],
    ["digitalocean-pat", FIXTURES.doPat],
    ["azure-storage-conn-str", FIXTURES.azureStorage],
    ["elevenlabs-api-key", FIXTURES.elevenLabsKey],
    ["hubspot-pat", FIXTURES.hubspotPat],
    ["airtable-pat", FIXTURES.airtablePat],
    ["clickup-personal-token", FIXTURES.clickupTok],
    ["asana-pat", FIXTURES.asanaPat],
    ["voyage-api-key", FIXTURES.voyageKey],
    ["twilio-api-key", FIXTURES.twilioKey],
    ["mailgun-api-key", FIXTURES.mailgunKey],
    ["launchdarkly-sdk-key", FIXTURES.launchDarklyKey],
    ["square-access-token", FIXTURES.squareTok],
    ["cerebras-api-key", FIXTURES.cerebrasKey],
    ["sourcegraph-access-token", FIXTURES.sourcegraphTok],
    ["age-secret-key", FIXTURES.ageKey],
    ["sonarqube-token", FIXTURES.sonarqubeTok],
    ["mapbox-secret-token", FIXTURES.mapboxTok],
    ["helicone-api-key", FIXTURES.heliconeKey],
    ["langfuse-secret-key", FIXTURES.langfuseKey],
    ["firecrawl-api-key", FIXTURES.firecrawlKey],
    ["browserbase-api-key", FIXTURES.browserbaseKey],
    ["apify-api-token", FIXTURES.apifyTok],
    ["polar-access-token", FIXTURES.polarTok],
    ["inngest-signing-key", FIXTURES.inngestKey],
    ["triggerdev-secret-key", FIXTURES.triggerKey],
    ["axiom-api-token", FIXTURES.axiomTok],
    ["unkey-root-key", FIXTURES.unkeyRoot],
  ])("independently matches %s with zero plaintext leak in preview", (expectedId, token) => {
    const res = scanText(`TOKEN=${token}`, { file: "a.txt", source: "git-repo" });
    expect(res.some((r) => r.id === expectedId)).toBe(true);
    expect(JSON.stringify(res)).not.toContain(token);
  });

  it("filters BUILTIN_RULES by category and search keyword", () => {
    const aiRules = filterRules(BUILTIN_RULES, { category: "ai-llm" });
    expect(aiRules.length).toBeGreaterThanOrEqual(10);
    expect(aiRules.every((r) => r.category === "ai-llm")).toBe(true);

    const doMatch = filterRules(BUILTIN_RULES, { category: "cloud-vcs", query: "digitalocean" });
    expect(doMatch.map((r) => r.id)).toEqual([
      "digitalocean-pat",
      "digitalocean-oauth-token",
      "digitalocean-refresh-token",
    ]);
  });

  it("matches env-paired Cohere, Mistral AI, and Deepgram keys cleanly", () => {
    const sample = [
      `COHERE_API_KEY=${FIXTURES.cohere}`,
      `MISTRAL_API_KEY="${FIXTURES.mistral}"`,
      `DEEPGRAM_API_KEY=${FIXTURES.deepgram}`,
    ].join("\n");
    const res = scanText(sample, { file: ".env", source: "dotenv" });
    const ids = res.map((r) => r.id);
    expect(ids).toEqual(["cohere-api-key", "mistral-api-key", "deepgram-api-key"]);
    for (const raw of [FIXTURES.cohere, FIXTURES.mistral, FIXTURES.deepgram]) {
      expect(JSON.stringify(res)).not.toContain(raw);
    }
  });

  it("extracts DB URI password span accurately even when username equals password", () => {
    const uri = "postgresql://sameuser9:sameuser9@localhost:5432/prod";
    const findings = scanText(uri, { file: ".env", source: "dotenv" });
    const db = findings.find((f) => f.id === "database-connection-uri");
    expect(db).toBeDefined();
    expect(db?.column).toBe(24);
  });

  it("detects Claude settings.local.json Bash(...) rules without duplicate span noise", () => {
    const claudeLocal = JSON.stringify({
      permissions: {
        allow: [
          "Bash(PGPASSWORD=ProdDbSecret9988 psql -h prod.example.net -U postgres)",
          `Bash(ANTHROPIC_API_KEY=${FIXTURES.anthropic} node run.js)`,
        ],
      },
    });
    const findings = scanText(claudeLocal, {
      file: ".claude/settings.local.json",
      relPath: ".claude/settings.local.json",
      source: "claude-code",
    });
    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.id)).toEqual([
      "claude-bash-permission-secret",
      "anthropic-api-key",
    ]);
  });

  it("detects inline sshpass, curl -u, and MYSQL_PWD in agent transcripts", () => {
    const line =
      "MYSQL_PWD=SqlLeak1234 && sshpass -p SshLeak5678 ssh root@host && curl -u svc:CurlLeak9012 https://x";
    const findings = scanText(line, { file: "~/.codex/sessions/r.jsonl", source: "codex" });
    expect(findings.map((f) => f.id)).toEqual([
      "inline-shell-env-password",
      "inline-curl-sshpass-auth",
      "inline-curl-sshpass-auth",
    ]);
  });

  it("filters low-entropy values when rule enforces minEntropy", () => {
    const lowEntropy = [
      'AWS_SECRET_ACCESS_KEY="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
      '{"mcpServers":{"x":{"env":{"MY_API_KEY":"AbcAbcAbcAbcAbcAbc"}}}}',
    ].join("\n");
    const findings = scanText(lowEntropy, {
      file: ".mcp.json",
      relPath: ".mcp.json",
      source: "cursor",
    });
    expect(findings).toHaveLength(0);
  });

  it("suppresses placeholders, env templates, and [REDACTED:...] markers", () => {
    const safeSample = [
      '{"mcpServers":{"gh":{"env":{"GITHUB_TOKEN":"${GITHUB_TOKEN}","OPENAI_API_KEY":"your_openai_api_key_here","PASSWORD":"[REDACTED:DB_PASSWORD]","SECRET_KEY":"<YOUR_SECRET_TOKEN>","API_KEY":"env:MY_KEY","DB_PASSWORD":"{{DB_PASS}}"}}}}',
      "PGPASSWORD=$PGPASSWORD psql -h localhost",
      "postgres://user:password@localhost:5432/dev",
      "CLOUDFLARE_API_TOKEN=xxxxxxxx_replace_me_placeholder_00000000",
    ].join("\n");

    const findings = scanText(safeSample, {
      file: ".mcp.json",
      relPath: ".mcp.json",
      source: "cursor",
    });
    expect(findings).toHaveLength(0);
  });

  it("classifies paths into expected AI agent stores", () => {
    expect(classifyPathSource("/repo/.claude/settings.local.json")).toBe("claude-code");
    expect(classifyPathSource("/home/u/.codex/sessions/a.jsonl")).toBe("codex");
    expect(classifyPathSource("/home/u/.gemini/settings.json")).toBe("gemini-cli");
    expect(classifyPathSource("/repo/.cursor/mcp.json")).toBe("cursor");
    expect(classifyPathSource("/repo/.windsurf/mcp.json")).toBe("windsurf");
    expect(classifyPathSource("/repo/.vscode/mcp.json")).toBe("vscode-mcp");
    expect(classifyPathSource("/home/u/Claude/claude_desktop_config.json")).toBe("claude-desktop");
    expect(classifyPathSource("/repo/opencode.json")).toBe("opencode");
    expect(classifyPathSource("/repo/.aider.chat.history.md")).toBe("aider");
    expect(classifyPathSource("/repo/.env.production")).toBe("dotenv");
    expect(classifyPathSource("/repo/src/app.ts")).toBe("git-repo");
  });

  it("honors ignoreRuleIds and minSeverity filters in scanText", () => {
    const content = `SLACK=${FIXTURES.slackHook}\nANTHROPIC=${FIXTURES.anthropic}\n`;
    const onlyCritical = scanText(content, {
      file: "a.txt",
      source: "git-repo",
      minSeverity: "critical",
    });
    expect(onlyCritical).toHaveLength(1);
    expect(onlyCritical[0]?.id).toBe("anthropic-api-key");

    const ignored = scanText(content, {
      file: "a.txt",
      source: "git-repo",
      ignoreRuleIds: new Set(["anthropic-api-key"]),
    });
    expect(ignored).toHaveLength(1);
    expect(ignored[0]?.id).toBe("slack-webhook");
  });

  it("summarizes rule counts by severity, category, and distinct providers", () => {
    const summary = summarizeRules(BUILTIN_RULES);
    expect(summary.total).toBe(222);
    expect(summary.providers).toBeGreaterThanOrEqual(125);
    expect(
      summary.bySeverity.critical +
        summary.bySeverity.high +
        summary.bySeverity.medium +
        summary.bySeverity.low,
    ).toBe(222);
    expect(
      summary.byCategory["ai-llm"] +
        summary.byCategory["cloud-vcs"] +
        summary.byCategory["infra-auth"] +
        summary.byCategory["agent-config"],
    ).toBe(222);
  });

  it("filters rules by provider and limit cleanly", () => {
    const slackRules = filterRules(BUILTIN_RULES, { provider: "slack" });
    expect(slackRules.map((r) => r.id)).toEqual([
      "slack-token",
      "slack-webhook",
      "slack-app-level-token",
    ]);
    const capped = filterRules(BUILTIN_RULES, { provider: "Slack", limit: 2 });
    expect(capped).toHaveLength(2);
  });

  it("detects v1.14.0 Render, DigitalOcean OAuth, Slack App, ReadMe, and Typeform tokens", () => {
    const renderKey = ["rnd", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8"].join("_");
    const doOauth = [
      "doo",
      "v1",
      "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    ].join("_");
    const slackApp = [
      "xapp",
      "1",
      "A0123BCDEF9",
      "1234567890123",
      "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8",
    ].join("-");
    const readmeKey = ["rdme", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8"].join(
      "_",
    );
    const typeformPat = [
      "tfp",
      "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789aBcDeFgH",
      "9xK2mP4qR7vL1n",
    ].join("_");
    const sample = [
      `RENDER=${renderKey}`,
      `DO_OAUTH=${doOauth}`,
      `SLACK_APP=${slackApp}`,
      `README=${readmeKey}`,
      `TYPEFORM=${typeformPat}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "render-api-key",
      "digitalocean-oauth-token",
      "slack-app-level-token",
      "readme-api-key",
      "typeform-pat",
    ]);
  });

  it("detects v1.15.0 PostHog, Stripe webhook, Netlify, Flutterwave, and Contentful tokens", () => {
    const phKey = ["phx", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sA4kM6pQ8wR"].join("_");
    const whSec = ["whsec", "8aB3cD5eF7gH9jK1mN3pQ5rS7tU9vW1xY3z"].join("_");
    const nfpKey = ["nfp", "7vL1nW5tY3bZ6cF0hJ8dG2sA4kM6pQ8wR9xK2mP4"].join("_");
    const flwSec = ["FLWSECK", "TEST", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6", "X"]
      .join("_")
      .replace("FLWSECK_TEST_", "FLWSECK_TEST-")
      .replace("_X", "-X");
    const cfPat = ["CFPAT", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sA4kM6pQ8wR1"].join("-");
    const sample = [
      `POSTHOG=${phKey}`,
      `STRIPE_WH=${whSec}`,
      `NETLIFY=${nfpKey}`,
      `FLW=${flwSec}`,
      `CONTENTFUL=${cfPat}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "posthog-personal-api-key",
      "stripe-webhook-secret",
      "netlify-pat",
      "flutterwave-secret-key",
      "contentful-pat",
    ]);
  });

  it("rejects malformed or low-entropy lookalikes for new v1.11, v1.12, v1.14, and v1.15 detectors", () => {
    const sample = [
      "HELICONE=sk-helicone-aaaaaaa-aaaaaaa-aaaaaaa-aaaaaaa",
      "FIRECRAWL=fc-nothexstring0123456789abcdefghij",
      "APIFY=apify_api_tooshort123",
      "BROWSERBASE=bb_live_short",
      "POLAR=polar_pat_tooshort",
      "INNGEST=signkey-prod-nothexvalue",
      "TRIGGER=tr_prod_short",
      "UNKEY=unkey_short",
      `RENDER=${["rnd", "short"].join("_")}`,
      `DO_OAUTH=${["doo", "v1", "nothex1234"].join("_")}`,
      `SLACK_APP=${["xapp", "1", "A1", "2", "short"].join("-")}`,
      `README=${["rdme", "shorttoken"].join("_")}`,
      `TYPEFORM=${["tfp", "short", "bad"].join("_")}`,
      `POSTHOG=${["phx", "tooshort"].join("_")}`,
      `STRIPE_WH=${["whsec", "tooshort"].join("_")}`,
      `NETLIFY=${["nfp", "tooshort"].join("_")}`,
      `CONTENTFUL=${["CFPAT", "tooshort"].join("-")}`,
      `ATLASSIAN=${["ATATT3", "short"].join("")}`,
      `DENO=${["ddp", "short"].join("_")}`,
      `GITLAB_RUNNER=${["glrt", "short"].join("-")}`,
      `RUBYGEMS=${["rubygems", "nothex0123"].join("_")}`,
      `ONEPASS=${["ops", "eyJshort"].join("_")}`,
    ].join("\n");
    expect(scanText(sample, { file: ".env", source: "dotenv" })).toHaveLength(0);
  });

  it("detects v1.16.0 Atlassian, Deno Deploy, GitLab Runner, RubyGems, and 1Password tokens without colliding with gitlab-pat", () => {
    const atlassianTok = ["ATATT3", "xFfGF09aB3cD5eF7gH9jK1mN3pQ5rS7tU9vW1xY3zAbC"].join("");
    const denoTok = ["ddp", "8aB3cD5eF7gH9jK1mN3pQ5rS7tU9vW1xY3z"].join("_");
    const glRunner = ["glrt", "9xK2mP4qR7vL1nW5tY3bZ6cF"].join("-");
    const rubyKey = ["rubygems", "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718"].join("_");
    const onePass = [
      "ops",
      "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9_9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2s",
    ].join("_");
    const sample = [
      `ATLASSIAN=${atlassianTok}`,
      `DENO=${denoTok}`,
      `RUNNER=${glRunner}`,
      `GEMS=${rubyKey}`,
      `ONEPASS=${onePass}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "atlassian-api-token",
      "deno-deploy-token",
      "gitlab-runner-token",
      "rubygems-api-key",
      "onepassword-service-token",
    ]);
  });

  it("sorts filtered rules by severity and id without mutating input", () => {
    const sorted = filterRules(BUILTIN_RULES, {
      provider: "GitLab",
      sort: "severity",
    });
    expect(sorted.map((r) => r.id)).toEqual([
      "gitlab-pat",
      "gitlab-deploy-token",
      "gitlab-k8s-agent-token",
      "gitlab-runner-token",
      "gitlab-trigger-token",
    ]);
    const byIdDescProvider = filterRules(BUILTIN_RULES, {
      provider: "Slack",
      sort: "id",
      limit: 2,
    });
    expect(byIdDescProvider.map((r) => r.id)).toEqual(["slack-app-level-token", "slack-token"]);
  });

  it("detects v1.17.0 Prefect, dbt Cloud, Bitbucket, GitLab Deploy, and Grafana Cloud tokens without colliding with sibling rules", () => {
    const prefectTok = ["pnu", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4"].join("_");
    const dbtTok = ["dbtu", "8aB3cD5eF7gH9jK1mN3pQ5rS7tU"].join("_");
    const bitbucketTok = ["ATBB", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4"].join("");
    const glDeployTok = ["gldt", "9xK2mP4qR7vL1nW5tY3bZ6cF"].join("-");
    const grafanaCloudTok = [
      "glc",
      "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9_9xK2mP4qR7vL1nW5tY3bZ6cF",
    ].join("_");
    const sample = [
      `PREFECT=${prefectTok}`,
      `DBT=${dbtTok}`,
      `BITBUCKET=${bitbucketTok}`,
      `GL_DEPLOY=${glDeployTok}`,
      `GRAFANA_CLOUD=${grafanaCloudTok}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "prefect-api-key",
      "dbt-cloud-token",
      "bitbucket-api-token",
      "gitlab-deploy-token",
      "grafana-cloud-token",
    ]);
  });

  it("detects v1.18.0 Terraform Cloud, Docker Hub, GitLab Trigger, crates.io, and NuGet tokens cleanly", () => {
    const tfTok = [
      "9xK2mP4qR7vL1n",
      "atlasv1",
      "8aB3cD5eF7gH9jK1mN3pQ5rS7tU9vW1xY3zAbC5dE7fG9hJ1kM3nP5qR7sT9uV",
    ].join(".");
    const dockerTok = ["dckr_pat", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8d"].join("_");
    const glTriggerTok = ["glptt", "9xK2mP4qR7vL1nW5tY3bZ6cF"].join("-");
    const cratesTok = ["cio", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2s"].join("");
    const nugetTok = ["oy2", "a8b3cd5ef7gh9jk1mn3pq5rs7tu9vw1xy3z4ab5cd6e"].join("");
    const sample = [
      `TFE=${tfTok}`,
      `DOCKER=${dockerTok}`,
      `GL_TRIGGER=${glTriggerTok}`,
      `CRATES=${cratesTok}`,
      `NUGET=${nugetTok}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "terraform-cloud-token",
      "docker-hub-pat",
      "gitlab-trigger-token",
      "crates-io-token",
      "nuget-api-key",
    ]);
  });

  it("detects v1.19.0 Codecov, Paddle, Brevo, Buildkite User, and Octopus Deploy tokens and excludes providers cleanly", () => {
    const codecovTok = ["ccu1", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1"].join("_");
    const paddleTok = ["pdl", "live", "apikey", "8aB3cD5eF7gH9jK1mN3pQ5rS7tU9vW1xY3z"].join("_");
    const brevoTok = [
      "xkeysib",
      "9a4f1c8e2b7d036a5c1f4e8b2d9a7c3e6f0b4d8a1c5e9f2b3d7a4c8e1f0b5d9a",
      "9xK2mP4qR7vL1nW5",
    ].join("-");
    const bkUserTok = ["bkua", "8aB3cD5eF7gH9jK1mN3pQ5rS7tU9vW1xY3zAb5Cd"].join("_");
    const octopusTok = ["API", "9XK2MP4QR7VL1NW5TY3BZ6CF0H8G2"].join("-");
    const sample = [
      `CODECOV=${codecovTok}`,
      `PADDLE=${paddleTok}`,
      `BREVO=${brevoTok}`,
      `BK_USER=${bkUserTok}`,
      `OCTOPUS=${octopusTok}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "codecov-upload-token",
      "paddle-api-key",
      "brevo-api-key",
      "buildkite-api-token",
      "octopus-deploy-api-key",
    ]);

    const filtered = filterRules(BUILTIN_RULES, { excludeProvider: "GitLab, Slack" });
    expect(filtered.some((r) => r.provider === "GitLab" || r.provider === "Slack")).toBe(false);
    expect(filtered.length).toBeLessThan(BUILTIN_RULES.length);
  });

  it("detects v1.20.0 CircleCI v2, Alibaba Cloud, Shopify Custom/Shared, and Hookdeck keys and filters minSeverity", () => {
    const ccipat = ["CCIPAT", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9p"].join("_");
    const aliKey = ["LTAI5t", "9xK2mP4qR7vL1nW5tY"].join("");
    const shopCustom = ["shpca", "9a4f1c8e2b7d036a5c1f4e8b2d9a7c3e"].join("_");
    const shopShared = ["shpss", "8e2b7d036a5c1f4e9a4f1c2d9a7c3e6b"].join("_");
    const hookdeck = ["hkdk", "live", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN"].join("_");
    const sample = [
      `CCI=${ccipat}`,
      `ALI=${aliKey}`,
      `SHOP_C=${shopCustom}`,
      `SHOP_S=${shopShared}`,
      `HDK=${hookdeck}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "circleci-pat-v2",
      "alibaba-cloud-access-key",
      "shopify-custom-app-token",
      "shopify-shared-secret",
      "hookdeck-api-key",
    ]);

    const criticalOnly = filterRules(BUILTIN_RULES, { minSeverity: "critical" });
    expect(criticalOnly.length).toBeGreaterThan(0);
    expect(criticalOnly.every((r) => r.severity === "critical")).toBe(true);
  });

  it("detects v1.21.0 GitLab Agent, Clojars, Dynatrace, DigitalOcean Refresh, and Linear OAuth tokens and excludes categories cleanly", () => {
    const glAgent = ["glagent", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR7"].join("-");
    const clojars = ["CLOJARS", "9a4f1c8e2b7d036a5c1f4e8b2d9a7c3e6f0b4d8a1c5e"].join("_");
    const dynatrace = [
      "dt0c01",
      "A9B8C7D6E5F4G3H2J1K0M9N8",
      "A1B2C3D4E5F6G7H8J9K0L1M2N3P4Q5R6S7T8U9V0W1X2Y3Z4A5B6C7D8E9F0G1H2",
    ].join(".");
    const doRefresh = [
      "dor_v1",
      "9a4f1c8e2b7d036a5c1f4e8b2d9a7c3e6f0b4d8a1c5e9f2b3d7a4c8e1f0b5d9a",
    ].join("_");
    const linearOauth = [
      "lin_oauth",
      "8e2b7d036a5c1f4e9a4f1c2d9a7c3e6b0f1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a",
    ].join("_");
    const sample = [
      `GL_AGENT=${glAgent}`,
      `CLOJARS=${clojars}`,
      `DYNATRACE=${dynatrace}`,
      `DO_REF=${doRefresh}`,
      `LINEAR_OA=${linearOauth}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "gitlab-k8s-agent-token",
      "clojars-deploy-token",
      "dynatrace-api-token",
      "digitalocean-refresh-token",
      "linear-oauth-token",
    ]);

    const filtered = filterRules(BUILTIN_RULES, {
      excludeCategory: ["agent-config", "infra-auth"],
    });
    expect(filtered.some((r) => r.category === "agent-config" || r.category === "infra-auth")).toBe(
      false,
    );
    expect(filtered.length).toBeLessThan(BUILTIN_RULES.length);
  });

  it("detects v1.22.0 Sentry Org, Doppler Personal, Vault Batch, Shopify Private App, and Duffel tokens without collisions", () => {
    const sentryOrg = [
      "sntrys",
      "eyJpYXQiOjE3MDAwMDAwMDAsInJlZ2lvbiI6Imh0dHBzOi8vc2VudHJ5LmlvIn0_9xK2mP4qR7",
    ].join("_");
    const dopplerPers = ["dp", "pt", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR7a8"].join(".");
    const vaultBatch = ["hvb", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ"].join(".");
    const shopPrivate = ["shppa", "9a4f1c8e2b7d036a5c1f4e8b2d9a7c3e"].join("_");
    const duffelTok = ["duffel", "live", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR"].join("_");
    const sample = [
      `SENTRY_ORG=${sentryOrg}`,
      `DOPPLER_P=${dopplerPers}`,
      `VAULT_B=${vaultBatch}`,
      `SHOP_P=${shopPrivate}`,
      `DUFFEL=${duffelTok}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "sentry-org-token",
      "doppler-personal-token",
      "vault-batch-token",
      "shopify-private-app-token",
      "duffel-api-token",
    ]);
  });

  it("detects v1.23.0 Vercel Access, Razorpay, Scalingo, Modrinth, and Figma OAuth tokens without collisions", () => {
    const vercelAccess = ["vcp", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR7a8b9c0d1"].join("_");
    const razorpayKey = ["rzp", "live", "9xK2mP4qR7vL1nW5tY3b"].join("_");
    const scalingoTok = ["tk-us", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL"].join("-");
    const modrinthTok = ["mrp", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN"].join("_");
    const figmaOauth = ["figu", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL"].join("_");
    const sample = [
      `VERCEL=${vercelAccess}`,
      `RAZORPAY=${razorpayKey}`,
      `SCALINGO=${scalingoTok}`,
      `MODRINTH=${modrinthTok}`,
      `FIGMA_OA=${figmaOauth}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "vercel-access-token",
      "razorpay-api-key",
      "scalingo-api-token",
      "modrinth-pat",
      "figma-oauth-token",
    ]);
  });

  it("detects v1.24.0 Shippo, EasyPost, Cal.com, Harness PAT, and Dropbox tokens without collisions", () => {
    const shippoTok = ["shippo", "live", "a4f9c2e8b1d7036a5c9e4f8b2d1a7c3e908f12ab"].join("_");
    const easypostKey = `EZAK${"a4f9c2e8b1d7036a5c9e4f8b2d1a7c3e908f12ab4c7e5d2a1b3f60"}`;
    const calcomKey = ["cal", "live", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN"].join("_");
    const harnessPat = [
      "pat",
      "9xK2mP4qR7vL1nW5tY3bZ6",
      "cF0hJ8dG2sQ4vN9pL1mR7a8b",
      "2kP5vW8nQ3zM6rT9xH4j",
    ].join(".");
    const dropboxTok = [
      "sl",
      "B9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR7a8b9c0d1E3f5g7H9j2K4m6N8p0Q2r4S6t8U0v2W4x6Y8z1A3c5E7g9J1k3M5n7P9q1R3s5T7u9V1w3X5y7Z9a2c4e6",
    ].join(".");
    const sample = [
      `SHIPPO=${shippoTok}`,
      `EASYPOST=${easypostKey}`,
      `CALCOM=${calcomKey}`,
      `HARNESS=${harnessPat}`,
      `DROPBOX=${dropboxTok}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "shippo-api-token",
      "easypost-api-key",
      "calcom-api-key",
      "harness-pat",
      "dropbox-access-token",
    ]);
  });

  it("detects v1.25.0 Jina AI, RunPod, Gitea, Frame.io, and Mailchimp tokens without collisions", () => {
    const jinaTok = ["jina", "a4f9c2e8b1d7036a5c9e4f8b2d1a7c3e908f12ab4c7e5d2a"].join("_");
    const runpodKey = ["rpa", "9K2M4Q7V1N5W3Y6B0C8J2D4S6Q9V1P7L3A8B5K2P"].join("_");
    const giteaTok = ["gta", "b7e4a91c3d8f206e5a1b9c4d7e2f803a6b5c1d9e"].join("_");
    const frameioTok = ["fio", "u", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR7a8b2kP5vW8nQ"].join(
      "-",
    );
    const mailchimpKey = ["c3d9f1a7b5e8204c6a9d3f7b1e5a8c2d", "us14"].join("-");
    const sample = [
      `JINA=${jinaTok}`,
      `RUNPOD=${runpodKey}`,
      `GITEA=${giteaTok}`,
      `FRAMEIO=${frameioTok}`,
      `MAILCHIMP=${mailchimpKey}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "jina-api-key",
      "runpod-api-key",
      "gitea-access-token",
      "frameio-developer-token",
      "mailchimp-api-key",
    ]);
  });

  it("detects v1.26.0 Yandex Cloud, Bitwarden, MailerSend, UpCloud, and Stytch tokens without collisions", () => {
    const yandexTok = `AQVN${"9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR7a"}`;
    const bitwardenTok = ["bws", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1mR7a"].join("_");
    const mailersendTok = [
      "mlsn",
      "a4f9c2e8b1d7036a5c9e4f8b2d1a7c3e908f12ab4c7e5d2a1b3f609d8c7e4a12",
    ].join(".");
    const upcloudTok = ["ucat", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1"].join("_");
    const stytchKey = ["secret", "live", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sQ4vN"].join("-");
    const sample = [
      `YANDEX=${yandexTok}`,
      `BITWARDEN=${bitwardenTok}`,
      `MAILERSEND=${mailersendTok}`,
      `UPCLOUD=${upcloudTok}`,
      `STYTCH=${stytchKey}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "yandex-cloud-iam-token",
      "bitwarden-access-token",
      "mailersend-api-token",
      "upcloud-api-token",
      "stytch-secret-key",
    ]);

    const descRules = filterRules(BUILTIN_RULES, { provider: "Slack", sort: "id", order: "desc" });
    expect(descRules[0]?.id).toBe("slack-webhook");
  });

  it("detects v1.27.0 Cartesia, Scrapfly, Tinybird, Tailscale OAuth, and Svix tokens without collisions", () => {
    const cartesiaTok = ["sk", "car", "9xK2mP4qR7vL1nW5tY3bZ6cF"].join("_");
    const scrapflyTok = ["scp", "live", "a4f9c2e8b1d7036a5c9e4f8b2d1a7c3e"].join("-");
    const tinybirdTok = [
      "p",
      "eyJ1IjogIjEyMzQ1NiIsICJpZCI6ICI5ZjhlN2Q2YyJ9",
      "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG",
    ].join(".");
    const tailscaleOAuth = ["tskey", "client", "9xK2mP4qR7vL", "1nW5tY3bZ6cF0hJ8dG2sQ4vN9pL1"].join(
      "-",
    );
    const svixTok = ["testsk", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG"].join("_");
    const sample = [
      `CARTESIA=${cartesiaTok}`,
      `SCRAPFLY=${scrapflyTok}`,
      `TINYBIRD=${tinybirdTok}`,
      `TAILSCALE_OAUTH=${tailscaleOAuth}`,
      `SVIX=${svixTok}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "cartesia-api-key",
      "scrapfly-api-key",
      "tinybird-auth-token",
      "tailscale-oauth-secret",
      "svix-auth-token",
    ]);

    const slackFiltered = filterRules(BUILTIN_RULES, {
      provider: "Slack",
      excludeIds: ["slack-token", "SLACK-WEBHOOK"],
    });
    expect(slackFiltered.map((r) => r.id)).toEqual(["slack-app-level-token"]);
  });

  it("detects v1.28.2 E2B Sandbox and Zep Memory API tokens cleanly", () => {
    const e2bTok = ["e2b", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8"].join("_");
    const zepTok = ["z", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sA4k"].join("_");
    const sample = [`E2B_API_KEY=${e2bTok}`, `ZEP_API_KEY=${zepTok}`].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["e2b-api-key", "zep-api-key"]);
  });

  it("detects v1.28.3 Mem0 and Composio API tokens cleanly", () => {
    const mem0Tok = ["m0", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sA4kQ1"].join("-");
    const composioTok = "cmp9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8";
    const lowEntropyMem0 = ["m0", "a".repeat(36)].join("-");
    const sample = [
      `MEM0_API_KEY=${mem0Tok}`,
      `COMPOSIO_API_KEY="${composioTok}"`,
      `MEM0_PLACEHOLDER=${lowEntropyMem0}`,
      'COMPOSIO_API_KEY="placeholder_not_real_token_value"',
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["mem0-api-key", "composio-api-key"]);
  });

  it("detects v1.28.4 Baseten and AssemblyAI API tokens cleanly", () => {
    const basetenTok = ["baseten", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8"].join(".");
    const assemblyTok = ["a9b8c7d6e5f4", "1a2b3c4d5e6f", "99887766"].join("");
    const lowEntropyBaseten = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const sample = [
      `BASETEN_API_KEY=${basetenTok}`,
      `ASSEMBLYAI_API_KEY="${assemblyTok}"`,
      `BASETEN_API_KEY=${lowEntropyBaseten}`,
      'ASSEMBLYAI_API_KEY="placeholder_not_real_key_val"',
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["baseten-api-key", "assemblyai-api-key"]);
  });

  it("detects v1.28.5 DeepInfra and fal.ai API tokens cleanly", () => {
    const deepinfraTok = ["di", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2"].join("_");
    const falTok = ["c4a9e1b2-7f3d-4c8e-9a10-2b5f8e1c4d7a", "7kX9mP2qR5vL8nW3tY1bZ4cF6hJ0g"].join(
      ":",
    );
    const lowEntropyDi = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyFal = "11111111-1111-1111-1111-111111111111:aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const sample = [
      `DEEPINFRA_API_KEY=${deepinfraTok}`,
      `FAL_KEY="${falTok}"`,
      `DEEPINFRA_TOKEN=${lowEntropyDi}`,
      `FAL_KEY=${lowEntropyFal}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["deepinfra-api-key", "fal-api-key"]);
  });

  it("detects v1.28.6 Modal and Novita AI API tokens cleanly", () => {
    const modalTok = ["as", "9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8"].join("-");
    const novitaTok = ["sk", "7kX9mP2qR5vL8nW3tY1bZ4cF6hJ0gD4"].join("_");
    const lowEntropyModal = "aaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyNovita = "placeholder_not_a_real_novita_key";
    const sample = [
      `MODAL_TOKEN_SECRET=${modalTok}`,
      `NOVITA_API_KEY="${novitaTok}"`,
      `MODAL_TOKEN_SECRET=${lowEntropyModal}`,
      `NOVITA_API_KEY=${lowEntropyNovita}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["modal-token-secret", "novita-api-key"]);
  });

  it("detects v1.28.7 SambaNova and Hyperbolic AI API tokens cleanly", () => {
    const sambaTok = ["sn", "8kX2mP4qR7vL1nW5tY3bZ6cF0hJ9"].join("-");
    const hyperbolicTok = ["hy", "9mN3pQ6sT2wZ5bK8dF1gH4jL7rV0xC2.test99"].join("_");
    const lowEntropySamba = "aaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyHyper = "placeholder_not_a_real_hyperbolic_key";
    const sample = [
      `SAMBANOVA_API_KEY=${sambaTok}`,
      `HYPERBOLIC_API_KEY="${hyperbolicTok}"`,
      `SAMBANOVA_API_KEY=${lowEntropySamba}`,
      `HYPERBOLIC_API_KEY=${lowEntropyHyper}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["sambanova-api-key", "hyperbolic-api-key"]);
  });

  it("detects v1.28.8 Nebius AI Studio and FriendliAI tokens cleanly", () => {
    const nebiusTok = ["nebius", "7kX2mP4qR9vL1nW5tY3bZ6cF0hJ8dG2"].join(".");
    const friendliPat = ["flp", "8kX2mP4qR7vL1nW5tY3bZ6cF0hJ9sA4dG"].join("_");
    const friendliEnvTok = ["pat", "9mN3pQ6sT2wZ5bK8dF1gH4jL7rV0xC2"].join("_");
    const lowEntropyNebius = "your_nebius_api_key_here";
    const lowEntropyFriendli = "your_friendli_token_here";
    const sample = [
      `NEBIUS_API_KEY=${nebiusTok}`,
      `FRIENDLI_PAT="${friendliPat}"`,
      `FRIENDLI_TOKEN="${friendliEnvTok}"`,
      `NEBIUS_API_KEY=${lowEntropyNebius}`,
      `FRIENDLI_TOKEN=${lowEntropyFriendli}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["nebius-api-key", "friendli-token", "friendli-token"]);
  });

  it("detects v1.28.9 SiliconFlow API keys and Lepton AI tokens cleanly without colliding", () => {
    const siliconflowKey = ["sk", "9kX2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sA4eU9jM1nB5pQ7rT3"].join("-");
    const leptonPat = ["lep", "8kX2mP4qR7vL1nW5tY3bZ6cF0hJ9sA4dG"].join("_");
    const leptonEnv = ["workspace", "9mN3pQ6sT2wZ5bK8dF1gH4jL7rV0xC2"].join("_");
    const lowEntropySf = ["sk", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].join("-");
    const lowEntropyLep = "your_lepton_token_here";
    const sample = [
      `SILICONFLOW_API_KEY=${siliconflowKey}`,
      `LEPTON_TOKEN="${leptonPat}"`,
      `LEPTON_API_TOKEN="${leptonEnv}"`,
      `SILICONFLOW_API_KEY=${lowEntropySf}`,
      `LEPTON_API_TOKEN=${lowEntropyLep}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["siliconflow-api-key", "lepton-api-token", "lepton-api-token"]);
  });

  it("detects v1.28.10 Chutes AI and Parasail AI keys cleanly without colliding", () => {
    const chutesPat = ["cpk", "7a9b3c5d2e4f8g1h6j0k9m2n4p7q5r8t1v3w"].join("_");
    const chutesEnv = ["chutes", "8mP3qR6sT2wZ5bK9dF1gH4jL7nV0xC2yE"].join("_");
    const parasailPat = ["psk", "9kX2mP4qR7vL1nW5tY3bZ6cF0hJ8dG"].join("-");
    const parasailEnv = ["parasail", "4mN7pQ2sT5wZ8bK1dF3gH6jL9rV0xC"].join("_");
    const lowEntropyChutes = "cpk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyParasail = "your_parasail_api_key_here";
    const sample = [
      `CHUTES_API_KEY=${chutesPat}`,
      `CHUTES_API_TOKEN="${chutesEnv}"`,
      `PARASAIL_KEY="${parasailPat}"`,
      `PARASAIL_API_KEY="${parasailEnv}"`,
      `CHUTES_API_KEY=${lowEntropyChutes}`,
      `PARASAIL_API_KEY=${lowEntropyParasail}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "chutes-api-key",
      "chutes-api-key",
      "parasail-api-key",
      "parasail-api-key",
    ]);
  });

  it("detects v1.28.11 TwelveLabs and Mixedbread AI keys cleanly without colliding", () => {
    const twelvePat = ["tlk", "7a9b3c5d2e4f8g1h6j0k9m2n4p7q5r8t"].join("_");
    const twelveEnv = ["twelvelabs", "8mP3qR6sT2wZ5bK9dF1gH4jL7nV0xC"].join("_");
    const mxbPat = ["mxb", "9kX2mP4qR7vL1nW5tY3bZ6cF0hJ8dG"].join("_");
    const mxbEnv = ["mixedbread", "4mN7pQ2sT5wZ8bK1dF3gH6jL9rV0xC"].join("_");
    const lowEntropyTwelve = "tlk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyMxb = "your_mixedbread_api_key_here";
    const sample = [
      `VIDEO_KEY="${twelvePat}"`,
      `TWELVELABS_API_KEY=${twelveEnv}`,
      `EMBED_KEY="${mxbPat}"`,
      `MXBAI_API_KEY="${mxbEnv}"`,
      `TWELVELABS_API_KEY=${lowEntropyTwelve}`,
      `MIXEDBREAD_API_KEY=${lowEntropyMxb}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "twelvelabs-api-key",
      "twelvelabs-api-key",
      "mixedbread-api-key",
      "mixedbread-api-key",
    ]);
  });

  it("detects v1.28.12 Upstage Solar and OpenPipe API keys cleanly without colliding", () => {
    const upPat = ["up", "7a9b3c5d2e4f8g1h6j0k9m2n4p7q5r8t"].join("_");
    const upEnv = ["upstage", "8mP3qR6sT2wZ5bK9dF1gH4jL7nV0xC"].join("_");
    const opPat = ["opk", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"].join("_");
    const opEnv = ["openpipe", "4mN7pQ2sT5wZ8bK1dF3gH6jL9rV0xC"].join("_");
    const lowEntropyUp = "up_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyOp = "your_openpipe_api_key_here";
    const sample = [
      `SOLAR_KEY="${upPat}"`,
      `UPSTAGE_API_KEY=${upEnv}`,
      `FINETUNE_KEY="${opPat}"`,
      `OPENPIPE_API_KEY="${opEnv}"`,
      `UPSTAGE_API_KEY=${lowEntropyUp}`,
      `OPENPIPE_API_KEY=${lowEntropyOp}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "upstage-api-key",
      "upstage-api-key",
      "openpipe-api-key",
      "openpipe-api-key",
    ]);
  });

  it("detects v1.28.13 Featherless AI and Kluster AI API keys cleanly without colliding", () => {
    const flPat = ["rc", "7a9b3c5d2e4f8a1b6c0d9e2f4a7b5c8d3e6f1a2b4c"].join("_");
    const flEnv = ["featherless", "8mP3qR6sT2wZ5bK9dF1gH4jL7nV0xC"].join("_");
    const klPat = ["kl", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"].join("_");
    const klEnv = ["kluster", "4mN7pQ2sT5wZ8bK1dF3gH6jL9rV0xC"].join("_");
    const lowEntropyFl = "rc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyKl = "your_kluster_api_key_here";
    const sample = [
      `INFERENCE_KEY="${flPat}"`,
      `FEATHERLESS_API_KEY=${flEnv}`,
      `DISTRIBUTED_KEY="${klPat}"`,
      `KLUSTER_API_KEY="${klEnv}"`,
      `FEATHERLESS_API_KEY=${lowEntropyFl}`,
      `KLUSTER_API_KEY=${lowEntropyKl}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "featherless-api-key",
      "featherless-api-key",
      "kluster-api-key",
      "kluster-api-key",
    ]);
  });

  it("detects v1.28.14 NVIDIA NIM and Requesty API keys cleanly without colliding", () => {
    const nvPat = ["nvapi", "7a9b3c5d2e4f8a1b6c0d9e2f4a7b5c8d3e6f1a2b4c"].join("-");
    const nvEnv = ["nvidia", "8mP3qR6sT2wZ5bK9dF1gH4jL7nV0xC"].join("_");
    const rqPat = ["rqsty", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"].join("-");
    const rqEnv = ["requesty", "4mN7pQ2sT5wZ8bK1dF3gH6jL9rV0xC"].join("_");
    const lowEntropyNv = "nvapi-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const lowEntropyRq = "your_requesty_api_key_here";
    const sample = [
      `NIM_KEY="${nvPat}"`,
      `NVIDIA_API_KEY=${nvEnv}`,
      `ROUTER_KEY="${rqPat}"`,
      `REQUESTY_API_KEY="${rqEnv}"`,
      `NVIDIA_NIM_API_KEY=${lowEntropyNv}`,
      `REQUESTY_API_KEY=${lowEntropyRq}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "nvidia-nim-api-key",
      "nvidia-nim-api-key",
      "requesty-api-key",
      "requesty-api-key",
    ]);
  });

  it("detects v1.28.15 AI21 Labs and Lambda Cloud API keys cleanly without false positives", () => {
    const aiPat = ["ai21", "4mP9qR2sT7wZ1bK5dF8gH3jL6nV0xC2yE"].join("-");
    const aiEnv = ["ai21key", "9a3b7c5d2e8f1a4b6c0d9e3f5a7b2c8d"].join("_");
    const lmEnv = ["lmbda", "7k2M9pQ4sT8wZ1bR5dF3gH6jN0vX4cY"].join("_");
    const lmCloud = ["lmbda", "8q5W2eR9tY4uI7oP1aS6dF3gH0jK5lZ"].join("_");
    const lowEntropyAi = "ai21-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholderLm = "your_lambda_api_key_here";
    const sample = [
      `AI21_KEY="${aiPat}"`,
      `AI21_API_KEY=${aiEnv}`,
      `LAMBDA_API_KEY="${lmEnv}"`,
      `LAMBDA_CLOUD_API_KEY=${lmCloud}`,
      `AI21_STUDIO_KEY=${lowEntropyAi}`,
      `LAMBDA_API_KEY=${placeholderLm}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "ai21-api-key",
      "ai21-api-key",
      "lambda-cloud-api-key",
      "lambda-cloud-api-key",
    ]);
  });

  it("detects v1.28.16 Vectara and Nomic AI API keys cleanly without false positives", () => {
    const vcPat = ["zqt", "7a9b3c5d2e4f8a1b6c0d9e2f4a7b5c8d3e6f"].join("_");
    const vcEnv = ["vct", "8mP3qR6sT2wZ5bK9dF1gH4jL7nV0xC"].join("_");
    const nmPat = ["nk", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"].join("-");
    const nmEnv = ["nomic", "4mN7pQ2sT5wZ8bK1dF3gH6jL9rV0xC"].join("_");
    const lowEntropyVc = "zqt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholderNm = "your_nomic_api_key_here";
    const sample = [
      `VECTARA_RAG_TOKEN="${vcPat}"`,
      `VECTARA_API_KEY=${vcEnv}`,
      `ATLAS_KEY="${nmPat}"`,
      `NOMIC_API_KEY=${nmEnv}`,
      `VECTARA_API_KEY=${lowEntropyVc}`,
      `NOMIC_API_KEY=${placeholderNm}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["vectara-api-key", "vectara-api-key", "nomic-api-key", "nomic-api-key"]);
  });

  it("detects v1.28.17 LlamaCloud and Portkey AI API keys cleanly without false positives", () => {
    const llxPat = ["llx", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f"].join("-");
    const llxEnv = ["lc", "8mP3qR6sT2wZ5bK9dF1gH4jL7nV0xC"].join("_");
    const pkEnv = ["pk", "9vX3mP6qR2sT5wZ8bK1dF4gH7jL0nC"].join("_");
    const pkHeader = ["pkhdr", "3a5c7e9b1d4f6h8j2k4m6p8q0s2w4z"].join("_");
    const lowEntropyLlx = "llx-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholderPk = "your_portkey_api_key_here";
    const sample = [
      `LLAMAPARSE_TOKEN="${llxPat}"`,
      `LLAMA_CLOUD_API_KEY=${llxEnv}`,
      `PORTKEY_API_KEY="${pkEnv}"`,
      `x-portkey-api-key: ${pkHeader}`,
      `LLAMA_CLOUD_API_KEY=${lowEntropyLlx}`,
      `PORTKEY_API_KEY=${placeholderPk}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual([
      "llamacloud-api-key",
      "llamacloud-api-key",
      "portkey-api-key",
      "portkey-api-key",
    ]);
  });

  it("detects v1.28.18 Gladia and Vapi Voice AI API keys cleanly without false positives", () => {
    const gladiaEnv = ["gl", "9xP3mQ6rT2wZ5bK8dF1gH4jL7nV0cA"].join("_");
    const gladiaHdr = ["6c2f9a4b", "8d1e", "47c3", "9b2a", "5e8f1c3d7a9e"].join("-");
    const vapiPriv = ["vp", "7mN2qR5tW8zB1dF4gH6jL9nP3sV0xC"].join("_");
    const vapiPub = ["3b8d1f4a", "9c2e", "46b7", "8a1d", "7f3c9e5b2a4d"].join("-");
    const lowEntropyGladia = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholderVapi = "your_vapi_api_key_here";
    const sample = [
      `GLADIA_API_KEY="${gladiaEnv}"`,
      `x-gladia-key: ${gladiaHdr}`,
      `VAPI_PRIVATE_KEY="${vapiPriv}"`,
      `VAPI_API_KEY=${vapiPub}`,
      `GLADIA_API_KEY=${lowEntropyGladia}`,
      `VAPI_API_KEY=${placeholderVapi}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["gladia-api-key", "gladia-api-key", "vapi-api-key", "vapi-api-key"]);
  });

  it("detects v1.28.19 Retell AI and Bland AI Voice Agent keys cleanly without false positives", () => {
    const retellTok = ["key", "8xM3qP7rT2wZ5bK9dF1gH4jL6nV0cA"].join("_");
    const retellEnv = ["rt", "6mN9qP2rT5wZ8bK1dF4gH7jL0nV3xC"].join("_");
    const blandOrg = ["org", "7mN2qR5tW8zB1dF4gH6jL9nP3sV0xC2a"].join("_");
    const blandEnv = ["bl", "9vX3mP6qR2sT5wZ8bK1dF4gH7jL0nC"].join("_");
    const lowEntropyRetell = "key_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholderBland = "your_bland_api_key_here";
    const sample = [
      `VOICE_AGENT_TOKEN="${retellTok}"`,
      `RETELL_API_KEY=${retellEnv}`,
      `ORG_AUTH="${blandOrg}"`,
      `BLAND_API_KEY=${blandEnv}`,
      `RETELL_API_KEY=${lowEntropyRetell}`,
      `BLAND_API_KEY=${placeholderBland}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["retell-api-key", "retell-api-key", "bland-api-key", "bland-api-key"]);
  });

  it("detects v1.28.20 Hume AI and PlayHT voice API keys cleanly without false positives", () => {
    const humeTok = ["hm", "9kL2mN5pQ8rS1tU4vW7xY0zB3cD6eF"].join("_");
    const humeSec = ["hs", "4aB7cD0eF3gH6jK9mN2pQ5rT8vW1xZ"].join("_");
    const playhtTok = ["ph", "7mN0pQ3rS6tU9vW2xY5zA8bC1dE4f"].join("_");
    const playhtSec = ["ps", "2dE5fG8hJ1kL4mN7pQ0rS3tV6wX9yZ"].join("_");
    const lowEntropyHume = "hm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholderPlayht = "your_playht_api_key_here";
    const sample = [
      `HUME_API_KEY="${humeTok}"`,
      `HUME_SECRET_KEY=${humeSec}`,
      `PLAYHT_API_KEY="${playhtTok}"`,
      `PLAYHT_SECRET_KEY=${playhtSec}`,
      `HUME_API_KEY=${lowEntropyHume}`,
      `PLAYHT_API_KEY=${placeholderPlayht}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["hume-api-key", "hume-api-key", "playht-api-key", "playht-api-key"]);
  });

  it("detects v1.28.21 Speechmatics and Murf AI voice API keys cleanly without false positives", () => {
    const speechTok = ["sm", "8xM3qP7rT2wZ5bK9dF1gH4jL6nV0cA"].join("_");
    const murfTok = ["ap2", "7f8b9c0d-1e2f-3a4b-5c6d-7e8f9a0b1c2d"].join("_");
    const murfEnv = ["mf", "4aB7cD0eF3gH6jK9mN2pQ5rT8vW1xZ"].join("_");
    const lowEntropySpeech = "sm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholderMurf = "your_murf_api_key_here";
    const sample = [
      `SPEECHMATICS_API_KEY="${speechTok}"`,
      `VOICE_DUBBING_KEY="${murfTok}"`,
      `MURF_API_KEY=${murfEnv}`,
      `SPEECHMATICS_API_KEY=${lowEntropySpeech}`,
      `MURF_API_KEY=${placeholderMurf}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["speechmatics-api-key", "murf-api-key", "murf-api-key"]);
  });

  it("detects v1.28.22 LMNT and Rime voice AI API keys cleanly without false positives", () => {
    const lmntTok = ["lmnt", "sk_9aB4cD7eF1gH3jK6mN8pQ2rT5vW0xZ"].join("_");
    const rimeTok = ["rm", "5zX8cV2bN6mK9jH4gF7dS1aP3wE0qR"].join("_");
    const lowEntropy = "lmnt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_rime_api_key_here";
    const sample = [
      `LMNT_API_KEY="${lmntTok}"`,
      `RIME_API_KEY=${rimeTok}`,
      `LMNT_API_KEY=${lowEntropy}`,
      `RIME_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["lmnt-api-key", "rime-api-key"]);
  });

  it("detects v1.28.23 Soniox and Sarvam AI speech API keys cleanly without false positives", () => {
    const sonioxTok = ["sx", "7kL2mN9pQ4rT6vW8xZ1aB3cD5eF0gH"].join("_");
    const sarvamTok = ["srv", "3hJ6kM9nP2qR5tV8wX1yZ4bC7dF0gL"].join("_");
    const lowEntropy = "sx_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_sarvam_api_key_here";
    const sample = [
      `SONIOX_API_KEY="${sonioxTok}"`,
      `SARVAM_API_KEY=${sarvamTok}`,
      `SARVAM_API_SUBSCRIPTION_KEY="${sarvamTok}"`,
      `SONIOX_API_KEY=${lowEntropy}`,
      `SARVAM_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["soniox-api-key", "sarvam-api-key", "sarvam-api-key"]);
  });

  it("detects v1.28.24 Resemble AI and Neuphonic voice API keys cleanly without false positives", () => {
    const resembleTok = ["rsm", "4kL9mN2pQ7rT3vW6xZ8aB1cD5eF0gH"].join("_");
    const neuphonicTok = ["nph", "8hJ2kM5nP9qR3tV6wX4yZ1bC7dF0gL"].join("_");
    const lowEntropy = "rsm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_neuphonic_api_key_here";
    const sample = [
      `RESEMBLE_API_KEY="${resembleTok}"`,
      `RESEMBLE_TOKEN=${resembleTok}`,
      `NEUPHONIC_API_KEY="${neuphonicTok}"`,
      `RESEMBLE_API_KEY=${lowEntropy}`,
      `NEUPHONIC_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["resemble-api-key", "resemble-api-key", "neuphonic-api-key"]);
  });

  it("detects v1.28.25 WellSaid Labs and CAMB.AI voice API keys cleanly without false positives", () => {
    const wellsaidTok = ["wsl", "9kL2mN5pQ8rT4vW7xZ1aB6cD3eF0gH"].join("_");
    const cambTok = ["cmb", "6hJ9kM2nP5qR8tV1wX3yZ7bC4dF0gL"].join("_");
    const lowEntropy = "wsl_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_camb_api_key_here";
    const sample = [
      `WELLSAID_API_KEY="${wellsaidTok}"`,
      `CAMB_API_KEY=${cambTok}`,
      `WELLSAID_API_KEY=${lowEntropy}`,
      `CAMB_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["wellsaid-api-key", "camb-api-key"]);
  });

  it("detects v1.28.26 Zyphra and Krea AI voice/image API keys cleanly without false positives", () => {
    const zyphraTok = ["zph", "8mQ4pR7tV2wX9yZ3aB6cD1eF5gH0jK"].join("_");
    const kreaTok = ["kra", "5nP9qS2uW4xZ7bC1dF3gH6jM8kL0pN"].join("_");
    const lowEntropy = "zph_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_krea_api_key_here";
    const sample = [
      `ZYPHRA_API_KEY="${zyphraTok}"`,
      `KREA_API_KEY=${kreaTok}`,
      `ZYPHRA_API_KEY=${lowEntropy}`,
      `KREA_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["zyphra-api-key", "krea-api-key"]);
  });

  it("detects v1.28.27 Inworld AI and Hedra character/voice API keys cleanly without false positives", () => {
    const inworldTok = ["inw", "7mN3pQ6rT9vW2xZ5aB8cD1eF4gH0jL"].join("_");
    const hedraTok = ["hdr", "4jK8mP2qS5uW9xZ3bC6dF1gH7kL0pR"].join("_");
    const lowEntropy = "inw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_hedra_api_key_here";
    const sample = [
      `INWORLD_API_KEY="${inworldTok}"`,
      `HEDRA_API_KEY=${hedraTok}`,
      `INWORLD_API_KEY=${lowEntropy}`,
      `HEDRA_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["inworld-api-key", "hedra-api-key"]);
  });

  it("detects v1.28.28 Fireflies.ai and tl;dv meeting/voice AI API keys cleanly without false positives", () => {
    const firefliesTok = ["ffl", "9xK2mN5pQ8rT1vW4yZ7bC0dE3gH6jL"].join("_");
    const tldvTok = ["tldv", "6mP3qS9uW2xZ5bC8dF1gH4kL7pR0tV"].join("_");
    const lowEntropy = "ffl_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_tldv_api_key_here";
    const sample = [
      `FIREFLIES_API_KEY="${firefliesTok}"`,
      `TLDV_API_KEY=${tldvTok}`,
      `FIREFLIES_API_KEY=${lowEntropy}`,
      `TLDV_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["fireflies-api-key", "tldv-api-key"]);
  });

  it("detects v1.28.29 Recall.ai and Symbl.ai meeting/conversation AI API keys cleanly without false positives", () => {
    const recallTok = ["rcl", "8xM2pQ5rT9vW1yZ4aB7cD0eF3gH6jL"].join("_");
    const symblTok = ["sym", "5jK9mP2qS6uW0xZ3bC7dF1gH4kL8pR"].join("_");
    const lowEntropy = "rcl_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_symbl_api_key_here";
    const sample = [
      `RECALL_API_KEY="${recallTok}"`,
      `SYMBL_API_KEY=${symblTok}`,
      `RECALL_API_KEY=${lowEntropy}`,
      `SYMBL_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["recall-api-key", "symbl-api-key"]);
  });

  it("detects v1.28.30 Fathom and Grain meeting/conversation AI API keys cleanly without false positives", () => {
    const fathomTok = ["fth", "9xN3qR7vU2wZ5aC8eF1hJ4kM7pS0tV"].join("_");
    const grainTok = ["grn", "4kM8pS2vW6yB0dE3gH7jL1nQ5rT9xZ"].join("_");
    const lowEntropy = "fth_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_grain_api_key_here";
    const sample = [
      `FATHOM_API_KEY="${fathomTok}"`,
      `GRAIN_API_KEY=${grainTok}`,
      `FATHOM_API_KEY=${lowEntropy}`,
      `GRAIN_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["fathom-api-key", "grain-api-key"]);
  });

  it("detects v1.28.31 Gong and Avoma conversation/meeting AI API keys cleanly without false positives", () => {
    const gongTok = ["gng", "7kN2qS5vX9zC3fH6jM0pR4tW8yB1dE"].join("_");
    const avomaTok = ["avm", "3mP7sV1xZ5bE9hK2nQ6tU0wY4aC8fG"].join("_");
    const lowEntropy = "gng_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_avoma_api_key_here";
    const sample = [
      `GONG_API_KEY="${gongTok}"`,
      `AVOMA_API_KEY=${avomaTok}`,
      `GONG_API_KEY=${lowEntropy}`,
      `AVOMA_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["gong-api-key", "avoma-api-key"]);
  });

  it("detects v1.28.32 Chorus and Clari conversation/revenue AI API keys cleanly without false positives", () => {
    const chorusTok = ["chr", "5mP8sV2xZ6bE0hK3nQ7tU1wY5aC9fH"].join("_");
    const clariTok = ["clr", "8nQ2tU6wY0bE4hK8nR1uX5zD9gJ3mP"].join("_");
    const lowEntropy = "chr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const placeholder = "your_clari_api_key_here";
    const sample = [
      `CHORUS_API_KEY="${chorusTok}"`,
      `CLARI_API_KEY=${clariTok}`,
      `CHORUS_API_KEY=${lowEntropy}`,
      `CLARI_API_KEY=${placeholder}`,
    ].join("\n");
    const ids = scanText(sample, { file: ".env", source: "dotenv" }).map((f) => f.id);
    expect(ids).toEqual(["chorus-api-key", "clari-api-key"]);
  });
});
