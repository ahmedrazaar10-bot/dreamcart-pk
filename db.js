const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

const DB_PATH = path.join(__dirname, "dreamcart.db");
const db = new DatabaseSync(DB_PATH);

db.exec("PRAGMA foreign_keys = ON;");
db.exec("PRAGMA journal_mode = WAL;");

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, keyHex] = stored.split(":");
  const expected = Buffer.from(keyHex, "hex");
  const actual = crypto.scryptSync(String(password), salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function initDatabase() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      phone TEXT DEFAULT '',
      city TEXT DEFAULT '',
      address TEXT DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'customer',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS categories (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      icon TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS products (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      price INTEGER NOT NULL,
      old_price INTEGER,
      badge TEXT,
      description TEXT NOT NULL,
      images_json TEXT NOT NULL DEFAULT '[]',
      art TEXT NOT NULL DEFAULT 'gift',
      stock INTEGER NOT NULL DEFAULT 25,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS customers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      name TEXT NOT NULL,
      phone TEXT NOT NULL,
      city TEXT NOT NULL,
      address TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_code TEXT NOT NULL UNIQUE,
      user_id INTEGER,
      customer_id INTEGER NOT NULL,
      customer_name TEXT NOT NULL,
      customer_phone TEXT NOT NULL,
      customer_city TEXT NOT NULL,
      customer_address TEXT NOT NULL,
      payment_method TEXT NOT NULL DEFAULT 'Cash on Delivery',
      subtotal INTEGER NOT NULL,
      delivery_fee INTEGER NOT NULL,
      total INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'Pending',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
      FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE RESTRICT
    );

    CREATE TABLE IF NOT EXISTS order_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_id INTEGER NOT NULL,
      product_id TEXT NOT NULL,
      product_title TEXT NOT NULL,
      unit_price INTEGER NOT NULL,
      qty INTEGER NOT NULL,
      line_total INTEGER NOT NULL,
      FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE
    );
  `);

  seedAdmin();
  seedCategories();
  seedProducts();
}

function seedAdmin() {
  const adminEmail = (process.env.ADMIN_EMAIL || "admin@dreamcart.pk").trim().toLowerCase();
  const adminPassword = process.env.ADMIN_PASSWORD || "DreamcartAdmin@2026";
  const existing = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
  if (!existing) {
    db.prepare(`
      INSERT INTO users (name, email, phone, city, address, password_hash, role, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 'admin', ?)
    `).run(
      "Dreamcart Admin",
      adminEmail,
      "923242512544",
      "Lahore",
      "Dreamcart.pk HQ",
      hashPassword(adminPassword),
      new Date().toISOString()
    );
  }
}

function seedCategories() {
  const count = db.prepare("SELECT COUNT(*) AS cnt FROM categories").get().cnt;
  if (count > 0) return;

  const categories = [
    { id: "bags", name: "Bags", icon: "👜", sort_order: 1 },
    { id: "jewelry", name: "Jewelry", icon: "💍", sort_order: 2 },
    { id: "watches", name: "Watches", icon: "⌚", sort_order: 3 },
    { id: "perfumes", name: "Perfumes", icon: "🌸", sort_order: 4 },
    { id: "makeup", name: "Makeup", icon: "💄", sort_order: 5 },
    { id: "clothes", name: "Clothes", icon: "👗", sort_order: 6 },
    { id: "shoes", name: "Shoes", icon: "👠", sort_order: 7 },
    { id: "accessories", name: "Accessories", icon: "🎀", sort_order: 8 },
    { id: "home", name: "Home & Decor", icon: "🕯️", sort_order: 9 },
    { id: "electronics", name: "Electronics & Gadgets", icon: "🎧", sort_order: 10 },
    { id: "gifts", name: "Gifts & Stationery", icon: "🎁", sort_order: 11 },
    { id: "kids", name: "Kids & Lifestyle", icon: "🧸", sort_order: 12 }
  ];

  const insert = db.prepare(
    "INSERT INTO categories (id, name, icon, sort_order) VALUES (?, ?, ?, ?)"
  );
  for (const cat of categories) {
    insert.run(cat.id, cat.name, cat.icon, cat.sort_order);
  }
}

function seedProducts() {
  const count = db.prepare("SELECT COUNT(*) AS cnt FROM products").get().cnt;
  if (count > 0) return;

  const now = new Date().toISOString();
  const products = [
    {
      id: "black-studded-chain-handbag",
      title: "Black Studded Chain Shoulder Bag",
      category: "bags",
      price: 2950,
      old_price: 3500,
      badge: "Featured",
      description: "Chic black studded crescent shoulder bag with silver chain strap and zip closure.",
      images: [
        { src: "bag1.jpeg", label: "Angle 1", alt: "Black Studded Chain Shoulder Bag front view" },
        { src: "bag2.jpeg", label: "Angle 2", alt: "Dreamcart.pk handbag and collection showcase" }
      ],
      art: "bag",
      stock: 18
    },
    {
      id: "quilted-mini-tote",
      title: "Quilted Blush Crossbody Bag",
      category: "bags",
      price: 2750,
      old_price: null,
      badge: "Best Seller",
      description: "Structured mini tote with adjustable strap and zip pocket.",
      images: [],
      art: "bag",
      stock: 20
    },
    {
      id: "pearl-drop-earrings",
      title: "Rose Gold Pearl Drop Earrings",
      category: "jewelry",
      price: 1150,
      old_price: 1450,
      badge: "Sale",
      description: "Tarnish-resistant rose gold hoops finished with luminous faux pearls.",
      images: [],
      art: "earrings",
      stock: 35
    },
    {
      id: "crystal-pendant-necklace",
      title: "Blush Heart Crystal Necklace Set",
      category: "jewelry",
      price: 1650,
      old_price: 1950,
      badge: "New",
      description: "Delicate heart pendant chain with matching stud earrings in a pink gift box.",
      images: [],
      art: "earrings",
      stock: 25
    },
    {
      id: "rose-smartwatch",
      title: "Blush Fit Smart Watch",
      category: "watches",
      price: 4450,
      old_price: 5200,
      badge: "Sale",
      description: "Step counter, notifications, and soft silicone strap in rose pink.",
      images: [],
      art: "watch",
      stock: 15
    },
    {
      id: "pearl-dial-wrist-watch",
      title: "Rose Gold Pearl Dial Watch",
      category: "watches",
      price: 3250,
      old_price: 3800,
      badge: "Best Seller",
      description: "Classic stainless steel rose gold strap watch with mother-of-pearl dial.",
      images: [],
      art: "watch",
      stock: 22
    },
    {
      id: "pink-bloom-eau-de-parfum",
      title: "Pink Bloom Eau de Parfum (50ml)",
      category: "perfumes",
      price: 2450,
      old_price: 2950,
      badge: "Best Seller",
      description: "Long-lasting floral rose and vanilla mist crafted for everyday elegance.",
      images: [],
      art: "serum",
      stock: 30
    },
    {
      id: "rose-glow-serum",
      title: "Rosehip & Niacinamide Glow Serum",
      category: "makeup",
      price: 1850,
      old_price: 2200,
      badge: "Best Seller",
      description: "Hydrating 30ml daily serum for soft, dewy, radiant skin.",
      images: [],
      art: "serum",
      stock: 30
    },
    {
      id: "velvet-lip-tint",
      title: "Petal Velvet Lip & Cheek Tint",
      category: "makeup",
      price: 890,
      old_price: null,
      badge: "New",
      description: "Long-wear rose berry tint that blends smoothly for a natural flush.",
      images: [],
      art: "lipstick",
      stock: 40
    },
    {
      id: "pastel-floral-kurti",
      title: "Blush Rose Embroidered Kurti",
      category: "clothes",
      price: 2650,
      old_price: 3200,
      badge: "Sale",
      description: "Breathable cotton lawn kurti with delicate floral embroidery for everyday elegance.",
      images: [],
      art: "dress",
      stock: 24
    },
    {
      id: "chiffon-scarf-set",
      title: "Soft Pearl Chiffon Dupatta",
      category: "clothes",
      price: 1250,
      old_price: null,
      badge: "New",
      description: "Lightweight pastel pink chiffon scarf with neat stitched edges.",
      images: [],
      art: "scarf",
      stock: 30
    },
    {
      id: "blush-block-heels",
      title: "Pastel Blush Block Sandals",
      category: "shoes",
      price: 2850,
      old_price: 3400,
      badge: "New",
      description: "Cushioned soft-strap block heels comfortable for festive and daily wear.",
      images: [],
      art: "bows",
      stock: 18
    },
    {
      id: "silk-scrunchie-claw-set",
      title: "Satin Scrunchie & Pearl Claw Set",
      category: "accessories",
      price: 750,
      old_price: 950,
      badge: "Sale",
      description: "5-piece pastel pink satin hair accessories bundle for effortless styling.",
      images: [],
      art: "bows",
      stock: 45
    },
    {
      id: "vanilla-rose-candle",
      title: "Vanilla & Rose Soy Candle",
      category: "home",
      price: 1450,
      old_price: 1750,
      badge: "Sale",
      description: "Hand-poured 200g scented soy wax jar candle for cozy rooms.",
      images: [],
      art: "candle",
      stock: 28
    },
    {
      id: "fairy-curtain-lights",
      title: "Warm Glow Fairy Lights (3m)",
      category: "home",
      price: 950,
      old_price: null,
      badge: null,
      description: "USB-powered soft warm LED string lights for bedrooms and vanity corners.",
      images: [],
      art: "lights",
      stock: 32
    },
    {
      id: "pastel-earbuds",
      title: "Pastel Pods Wireless Earbuds",
      category: "electronics",
      price: 3490,
      old_price: 4100,
      badge: "Best Seller",
      description: "Compact Bluetooth 5.3 earbuds with charging case and clear call mic.",
      images: [],
      art: "earbuds",
      stock: 20
    },
    {
      id: "dream-gift-hamper",
      title: "Dreamcart Pink Gift Box",
      category: "gifts",
      price: 2490,
      old_price: null,
      badge: "Best Seller",
      description: "Curated hamper with scented candle, silk scrunchie, and greeting card.",
      images: [],
      art: "gift",
      stock: 20
    },
    {
      id: "floral-planner-set",
      title: "A5 Aesthetic Planner & Pen Set",
      category: "gifts",
      price: 1100,
      old_price: 1350,
      badge: "New",
      description: "Hardcover daily organizer notebook with gold foil cover and gel pens.",
      images: [],
      art: "notebook",
      stock: 25
    },
    {
      id: "plush-bunny-toy",
      title: "Cuddly Blush Plush Bunny",
      category: "kids",
      price: 1390,
      old_price: null,
      badge: "New",
      description: "Ultra-soft hypoallergenic plush companion for kids and nurseries.",
      images: [],
      art: "bunny",
      stock: 25
    },
    {
      id: "insulated-tumbler",
      title: "Rose Insulated Tumbler with Straw",
      category: "kids",
      price: 1950,
      old_price: 2300,
      badge: "Best Seller",
      description: "Double-wall stainless steel 900ml tumbler keeps drinks cold for hours.",
      images: [],
      art: "tumbler",
      stock: 25
    }
  ];

  const insert = db.prepare(`
    INSERT INTO products (id, title, category, price, old_price, badge, description, images_json, art, stock, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const p of products) {
    insert.run(
      p.id,
      p.title,
      p.category,
      p.price,
      p.old_price,
      p.badge,
      p.description,
      JSON.stringify(p.images),
      p.art,
      p.stock,
      now
    );
  }
}

module.exports = {
  db,
  initDatabase,
  hashPassword,
  verifyPassword
};
