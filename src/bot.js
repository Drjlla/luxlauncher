// Discord bot: verifies that a user is in your server and holds the required role.
const { Client, GatewayIntentBits, ActivityType, Events } = require('discord.js');
const config = require('./config');

let client = null;
let ready = false;
const cache = new Map(); // userId -> { at, result }

function start() {
  if (!config.botToken) {
    console.warn('[bot] No DISCORD_BOT_TOKEN set – bot not started.');
    return;
  }
  client = new Client({ intents: [GatewayIntentBits.Guilds] });
  client.once(Events.ClientReady, async (c) => {
    ready = true;
    console.log(`[bot] Logged in as ${c.user.tag}`);
    c.user.setActivity('Living Luxury', { type: ActivityType.Watching });
    try {
      const guild = await c.guilds.fetch(config.guildId);
      const role = await guild.roles.fetch(config.requiredRoleId);
      console.log(`[bot] Guarding "${guild.name}" – required role: ${role ? role.name : '(NOT FOUND – check REQUIRED_ROLE_ID)'}`);
    } catch {
      console.error('[bot] Could not access GUILD_ID. Invite the bot to your server and check the ID.');
    }
  });
  client.on('error', (e) => console.error('[bot]', e.message));
  client.login(config.botToken).catch((e) => console.error('[bot] Login failed:', e.message));
}

/**
 * Returns { allowed, reason, isOwnerRole, nick }.
 * reason: 'ok' | 'not_member' | 'missing_role' | 'bot_offline'
 */
async function checkMember(userId, { force = false } = {}) {
  if (config.devLoginUserId && userId === config.devLoginUserId) {
    return { allowed: true, reason: 'ok', isOwnerRole: false, nick: null, roles: ['Owner', 'Staff', 'Member'] };
  }
  const hit = cache.get(userId);
  if (!force && hit && Date.now() - hit.at < config.roleRecheckMs) return hit.result;
  // Right after the server starts the bot needs a few seconds to connect; wait for it instead of
  // failing (which used to bounce already-signed-in members back to the sign-in screen).
  if (client && !ready) await waitForReady(15000);
  if (!client || !ready) {
    // Fail closed, but keep a recent positive result if the bot briefly reconnects.
    if (hit && hit.result.allowed && Date.now() - hit.at < 10 * 60 * 1000) return hit.result;
    return { allowed: false, reason: 'bot_offline', isOwnerRole: false };
  }
  let result;
  try {
    const guild = await client.guilds.fetch(config.guildId);
    const member = await guild.members.fetch({ user: userId, force: true });
    const has = member.roles.cache.has(config.requiredRoleId);
    result = {
      allowed: has,
      reason: has ? 'ok' : 'missing_role',
      isOwnerRole: !!(config.ownerRoleId && member.roles.cache.has(config.ownerRoleId)),
      nick: member.nickname || null,
      // Role names shown on the Account page, highest role first.
      roles: member.roles.cache
        .filter((r) => r.id !== guild.id)
        .sort((a, b) => b.position - a.position)
        .map((r) => r.name)
        .slice(0, 12),
    };
  } catch (e) {
    if (e.code === 10007 || e.code === 10013) result = { allowed: false, reason: 'not_member', isOwnerRole: false };
    else {
      console.error('[bot] member check failed:', e.message);
      return { allowed: false, reason: 'bot_offline', isOwnerRole: false };
    }
  }
  cache.set(userId, { at: Date.now(), result });
  return result;
}

function waitForReady(ms) {
  return new Promise((resolve) => {
    if (ready || !client) return resolve();
    const t = setTimeout(done, ms);
    function done() { clearTimeout(t); client.off(Events.ClientReady, done); resolve(); }
    client.once(Events.ClientReady, done);
  });
}

async function lookupUser(userId) {
  if (!client || !ready) return null;
  try {
    const u = await client.users.fetch(userId);
    return { id: u.id, username: u.globalName || u.username, avatar: u.displayAvatarURL({ size: 128, extension: 'png' }) };
  } catch { return null; }
}

function forget(userId) { cache.delete(userId); }
// Store a result verified another way (the user's own OAuth member info) so the bot can take over re-checks.
function prime(userId, result) { cache.set(userId, { at: Date.now(), result }); }
function isReady() { return ready; }

module.exports = { start, checkMember, lookupUser, forget, prime, isReady };
