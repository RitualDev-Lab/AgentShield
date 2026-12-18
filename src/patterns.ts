import type { SecretPattern } from "./types.js";

export const BUILTIN_PATTERNS: SecretPattern[] = [
  // 1. AI & LLM Providers
  {
    id: "anthropic-api-key",
    name: "Anthropic Claude Key",
    category: "ai",
    severity: "critical",
    regex: /\b(sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{40,120})\b/g,
    description: "Anthropic Claude API Key",
  },
  {
    id: "openai-api-key",
    name: "OpenAI Secret Key",
    category: "ai",
    severity: "critical",
    regex: /\b(sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,120})\b/g,
    description: "OpenAI API Secret Key or Service Account Key",
  },
  {
    id: "google-gemini-key",
    name: "Google Gemini / AI Studio Key",
    category: "ai",
    severity: "critical",
    regex: /\b(AIzaSy[A-Za-z0-9_-]{33})\b/g,
    description: "Google Cloud / Gemini AI Studio API Key",
  },
  {
    id: "huggingface-token",
    name: "Hugging Face User Access Token",
    category: "ai",
    severity: "critical",
    regex: /\b(hf_[A-Za-z0-9]{34,60})\b/g,
    description: "Hugging Face API / Inference Token",
  },

  // 2. Cloud Providers
  {
    id: "aws-access-key-id",
    name: "AWS Access Key ID",
    category: "cloud",
    severity: "critical",
    regex: /\b((?:AKIA|ABIA|ACCA|ASIA|AIDA|AGPA|AIPA|ANPA|ANVA|AROA|A3T[A-Z0-9])[0-9A-Z]{16})\b/g,
    description: "Amazon Web Services Access Key ID or IAM Identifier",
  },
  {
    id: "aws-secret-access-key",
    name: "AWS Secret Access Key",
    category: "cloud",
    severity: "critical",
    regex:
      /(?:aws_secret_access_key|aws_secret|secret_key|secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi,
    description: "Amazon Web Services Secret Key",
  },
  {
    id: "cloudflare-api-token",
    name: "Cloudflare API Token",
    category: "cloud",
    severity: "critical",
    // DFA-safe: literal prefix alternation plus one bounded character class (no
    // nested quantifiers). Scannable tokens carry a cfk_/cfut_/cfat_/cfoat_ prefix
    // followed by a 40-char body plus checksum. NOTE: a bare 40-char branch was
    // considered for legacy Global API Keys but dropped — it collides with any
    // 40-char token-shaped string (e.g. ghp_ + 36-char bodies = 40 chars), causing
    // mislabeled findings and false positives on git SHAs and similar identifiers.
    regex: /\b((?:cfk|cfut|cfat|cfoat)_[A-Za-z0-9_-]{32,120})\b/g,
    description: "Cloudflare API Token (prefixed cfk_/cfut_/cfat_/cfoat_ formats)",
  },
  {
    id: "vercel-api-token",
    name: "Vercel API Token",
    category: "cloud",
    severity: "critical",
    // DFA-safe: literal prefix alternation plus one bounded character class.
    // Tokens carry a vcp_/vci_/vca_/vcr_/vck_ prefix (personal, team, integration,
    // app, and AI Gateway credentials). NOTE: a bare 24-char alphanumeric branch
    // was considered for legacy tokens but dropped — 24-char substrings occur
    // inside countless longer identifiers and tokens, causing false positives and
    // mislabeled findings on unrelated credential shapes.
    regex: /\b((?:vcp|vci|vca|vcr|vck)_[A-Za-z0-9_-]{20,80})\b/g,
    description: "Vercel Personal, Team, Integration, or App Access Token",
  },

  // 3. SaaS, Payments & Auth
  {
    id: "stripe-secret-key",
    name: "Stripe Secret / Restricted Key",
    category: "saas",
    severity: "critical",
    regex: /\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,100})\b/g,
    description: "Stripe Payment Secret or Restricted API Key",
  },
  {
    id: "github-pat",
    name: "GitHub Personal Access Token",
    category: "vcs",
    severity: "critical",
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b/g,
    description: "GitHub Fine-Grained or Classic Personal Access Token",
  },
  {
    id: "slack-webhook",
    name: "Slack Incoming Webhook",
    category: "saas",
    severity: "high",
    regex:
      /https:\/\/hooks\.slack\.com\/services\/(T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{24})/g,
    description: "Slack Incoming Webhook URL",
  },
  {
    id: "supabase-personal-access-token",
    name: "Supabase Personal Access Token",
    category: "saas",
    severity: "critical",
    // DFA-safe: literal sbp_ prefix (with optional oauth_/v0_ variant segment from
    // the Supabase CLI grammar) plus a single bounded 40-char character class.
    regex: /\b(sbp_(?:oauth_|v0_)?[A-Za-z0-9_-]{40})\b/g,
    description: "Supabase Personal Access Token (Management API / CLI)",
  },
  {
    id: "supabase-secret-key",
    name: "Supabase Secret API Key (service_role)",
    category: "saas",
    severity: "critical",
    // DFA-safe: literal sb_secret_ prefix plus a single bounded base64url class.
    // Body is 31 chars in current issuance (22-char random segment, underscore,
    // 8-char checksum); the range hedges documented generation drift. The
    // publishable (sb_publishable_) key is deliberately excluded: it is safe to ship.
    regex: /\b(sb_secret_[A-Za-z0-9_-]{24,64})\b/g,
    description: "Supabase Secret API Key replacing the legacy service_role JWT key",
  },
  {
    id: "jwt-token",
    name: "JSON Web Token (JWT)",
    category: "generic",
    severity: "medium",
    regex: /\b(ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
    description: "Cryptographically signed JWT bearer token",
  },

  // 4. Cryptographic Private Keys
  {
    id: "private-key-block",
    name: "Private Cryptographic Key",
    category: "crypto",
    severity: "critical",
    regex:
      /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?(?:PRIVATE )?KEY(?: BLOCK)?-----[\s\S]+?-----END (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?(?:PRIVATE )?KEY(?: BLOCK)?-----/g,
    description: "PEM-encoded RSA, OpenSSH, PGP, or private TLS key block",
  },

  // 5. Generic Sensitive Assignments (ENV files)
  {
    id: "generic-secret-assignment",
    name: "Generic Secret Assignment",
    category: "generic",
    severity: "high",
    regex:
      /\b(?:DB_PASSWORD|DATABASE_PASSWORD|POSTGRES_PASSWORD|MYSQL_PASSWORD|REDIS_PASSWORD|ADMIN_PASSWORD|ROOT_PASSWORD|STRIPE_KEY|API_KEY|SECRET_KEY|ACCESS_KEY|PRIVATE_KEY|SIGNING_KEY|MASTER_KEY|ENCRYPTION_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|API_TOKEN|GITHUB_TOKEN|NPM_TOKEN|BOT_TOKEN|PASS_TOKEN|CLIENT_SECRET|WEBHOOK_SECRET|JWT_SECRET|SESSION_SECRET|APP_SECRET|[A-Z0-9_]+_(?:PASSWORD|PASSWD|SECRET|CREDENTIAL|API_KEY|SECRET_KEY|ACCESS_KEY|PRIVATE_KEY|SIGNING_KEY|ENCRYPTION_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|API_TOKEN|BOT_TOKEN|PASS_TOKEN|STRIPE_KEY))\s*[:=]\s*["']?(?!\$)([^\s"'`<>[\]{}()]{6,120})["']?/gi,
    description: "Standard environment variable secret assignment",
  },
];
