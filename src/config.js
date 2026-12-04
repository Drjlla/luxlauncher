const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const list = (v) => (v || '').split(',').map((s) => s.trim()).filter(Boolean);

const config = {
  port: Number(process.env.PORT || 3000),
  publicUrl: (process.env.PUBLIC_URL || 'http://localhost:3000').replace(/\/+$/, ''),
  clientId: process.env.DISCORD_CLIENT_ID || '',
  clientSecret: process.env.DISCORD_CLIENT_SECRET || '',
  botToken: process.env.DISCORD_BOT_TOKEN || '',
  guildId: process.env.GUILD_ID || '',
  requiredRoleId: process.env.REQUIRED_ROLE_ID || '',
  ownerIds: list(process.env.OWNER_IDS),
  ownerRoleId: process.env.OWNER_ROLE_ID || '',
  jwtSecret: process.env.JWT_SECRET || '',
  roleRecheckMs: Number(process.env.ROLE_RECHECK_SECONDS || 120) * 1000,
  maxUploadBytes: Number(process.env.MAX_UPLOAD_MB || 2048) * 1024 * 1024,
  // Dev-only test login (never enabled unless explicitly set, refused in production)
  devLoginUserId: process.env.DEV_LOGIN_USER_ID || '',

  dataDir: path.join(__dirname, '..', 'data'),
  uploadsDir: path.join(__dirname, '..', 'data', 'uploads'),
  mediaDir: path.join(__dirname, '..', 'data', 'media'),
  updatesDir: path.join(__dirname, '..', 'updates'),
};

const missing = [];
for (const [k, v] of Object.entries({
  DISCORD_CLIENT_ID: config.clientId,
  DISCORD_CLIENT_SECRET: config.clientSecret,
  DISCORD_BOT_TOKEN: config.botToken,
  GUILD_ID: config.guildId,
  REQUIRED_ROLE_ID: config.requiredRoleId,
  JWT_SECRET: config.jwtSecret,
})) if (!v) missing.push(k);

if (config.jwtSecret && config.jwtSecret.length < 32) {
  console.error('JWT_SECRET must be at least 32 characters.');
  process.exit(1);
}
if (config.devLoginUserId && process.env.NODE_ENV === 'production') {
  console.error('DEV_LOGIN_USER_ID must not be set in production.');
  process.exit(1);
}
if (missing.length && !config.devLoginUserId) {
  console.error('Missing required settings in server/.env: ' + missing.join(', '));
  process.exit(1);
}
if (!config.jwtSecret) config.jwtSecret = require('crypto').randomBytes(48).toString('hex');

module.exports = config;
