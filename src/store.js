// Tiny JSON-file database. All launcher content lives in data/db.json.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('./config');

const DB_FILE = path.join(config.dataDir, 'db.json');

const now = () => new Date().toISOString();
const id = () => crypto.randomBytes(8).toString('hex');

function seed() {
  const t = now();
  const catTut = id(), catDl = id();
  const welcome = id();
  return {
    settings: {
      brandName: 'Living Luxury',
      welcomeTitle: 'Hey, {username} 👋',
      welcomeSubtitle: 'Welcome to Living Luxury.',
      featuredAnnouncementId: welcome,
      cardsTitle: 'Explore',
      discordUrl: '',
      youtubeUrl: '',
      credits: '',
      recorderBlocklist: '',
    },
    announcements: [
      {
        id: welcome, title: 'Welcome to Living Luxury',
        body: 'This is your featured announcement. Edit or replace it any time from the Owner Panel → Announcements, and choose which one is featured under Owner Panel → Dashboard.',
        image: '', tag: 'Featured', createdAt: t, updatedAt: t,
      },
    ],
    cards: [
      { id: id(), title: 'Tutorials', description: 'Step-by-step guides and walkthroughs.', icon: 'book', target: 'tutorials', url: '', visible: true },
      { id: id(), title: 'Downloads', description: 'Files, tools and extra resources.', icon: 'download', target: 'downloads', url: '', visible: true },
      { id: id(), title: 'Updates', description: 'See what is new in the launcher.', icon: 'sparkles', target: 'updates', url: '', visible: true },
      { id: id(), title: 'Your Profile', description: 'Customize how your launcher looks.', icon: 'user', target: 'profile', url: '', visible: true },
    ],
    categories: [
      { id: catTut, name: 'Getting Started', type: 'tutorial' },
      { id: catDl, name: 'Essentials', type: 'download' },
    ],
    tutorials: [
      {
        id: id(), title: 'How to use the launcher', description: 'A quick tour of every section.', categoryId: catTut,
        videoUrl: '', thumbnail: '', content: '## Navigating\nUse the sidebar on the left to move between **Home**, **Updates**, **Tutorials**, **Downloads**, **Profile** and **Settings**.\n\n## Customizing\nOpen **Profile** to pick a theme and accent colour. Changes save automatically.',
        attachments: [], createdAt: t, updatedAt: t,
      },
    ],
    downloads: [],
    updates: [
      { id: id(), title: 'Launcher released', version: '1.0.0', body: '- Discord sign-in with role verification\n- Owner Panel for managing all content\n- Themes and appearance customization', createdAt: t, updatedAt: t },
    ],
    files: [],
    admins: [],
    prefs: {},
    users: {},
  };
}

let db;
function load() {
  fs.mkdirSync(config.dataDir, { recursive: true });
  fs.mkdirSync(config.uploadsDir, { recursive: true });
  fs.mkdirSync(config.mediaDir, { recursive: true });
  fs.mkdirSync(config.updatesDir, { recursive: true });
  if (fs.existsSync(DB_FILE)) {
    db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const s = seed();
    for (const k of Object.keys(s)) if (db[k] === undefined) db[k] = s[k];
    db.settings = { ...s.settings, ...db.settings };
  } else {
    db = seed();
    save();
  }
  return db;
}

let saveTimer = null;
// Batches writes: at most one disk write per 50 ms, and a pending write always happens.
function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(flush, 50);
}
function flush() {
  saveTimer = null;
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}
for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => { if (saveTimer) { clearTimeout(saveTimer); flush(); } process.exit(0); });

module.exports = { load, save, get db() { return db; }, id, now };
