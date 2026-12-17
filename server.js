const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const express = require("express");
const multer = require("multer");
const { db, initDatabase, hashPassword, verifyPassword } = require("./db");

initDatabase();

const PORT = Number(process.env.PORT || 3000);
const FREE_DELIVERY_THRESHOLD = 3500;
const DELIVERY_FEE = 200;
const VALID_ORDER_STATUSES = ["Pending", "Confirmed", "Shipped", "Delivered", "Cancelled"];

const SECRET_FILE = path.join(__dirname, ".dreamcart_secret");
function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  if (fs.existsSync(SECRET_FILE)) {
    return fs.readFileSync(SECRET_FILE, "utf8").trim();
  }
  const generated = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(SECRET_FILE, generated, "utf8");
  return generated;
}
const SESSION_SECRET = getSessionSecret();

const UPLOADS_DIR = path.join(__dirname, "uploads");
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOADS_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase() || ".jpg";
    const safeExt = [".jpg", ".jpeg", ".png", ".webp"].includes(ext) ? ext : ".jpg";
    cb(null, `product-${Date.now()}-${crypto.randomBytes(4).toString("hex")}${safeExt}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (/^image\/(jpeg|jpg|png|webp)$/i.test(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error("Only JPEG, PNG, and WebP images are allowed."));
    }
  }
});

function signSession(payload) {
  const data = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest("base64url");
  return `${data}.${sig}`;
}

function verifySession(token) {
  if (!token || !token.includes(".")) return null;
  const [data, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
    if (!parsed || !parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const pair of cookieHeader.split(";")) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    const val = pair.slice(idx + 1).trim();
    out[key] = decodeURIComponent(val);
  }
  return out;
}

function setSessionCookie(res, user) {
  const token = signSession({
    userId: user.id,
    role: user.role,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  });
  res.setHeader(
    "Set-Cookie",
    `dreamcart_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${7 * 24 * 60 * 60}`
  );
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", "dreamcart_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0");
}

function sanitizeUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    phone: row.phone || "",
    city: row.city || "",
    address: row.address || "",
    role: row.role,
    createdAt: row.created_at
  };
}

function mapProduct(row) {
  let images = [];
  try {
    images = JSON.parse(row.images_json || "[]");
  } catch {
    images = [];
  }
  return {
    id: row.id,
    title: row.title,
    category: row.category,
    price: row.price,
    oldPrice: row.old_price,
    badge: row.badge,
    description: row.description,
    images: Array.isArray(images) ? images : [],
    art: row.art || "gift",
    stock: row.stock,
    createdAt: row.created_at
  };
}

function slugifyTitle(title) {
  const base = String(title || "product")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40) || "product";
  return `${base}-${crypto.randomBytes(2).toString("hex")}`;
}

const app = express();
app.use(express.json({ limit: "2mb" }));

// Block direct HTTP access to backend/database/config files
const PROTECTED_PATHS = new Set([
  "/server.js",
  "/db.js",
  "/package.json",
  "/package-lock.json",
  "/dreamcart.db",
  "/dreamcart.db-wal",
  "/dreamcart.db-shm",
  "/.dreamcart_secret"
]);
app.use((req, res, next) => {
  if (PROTECTED_PATHS.has(req.path.toLowerCase()) || req.path.toLowerCase().startsWith("/node_modules")) {
    return res.status(404).send("Not Found");
  }
  next();
});

// Attach authenticated user if session cookie exists
app.use((req, _res, next) => {
  const cookies = parseCookies(req.headers.cookie);
  const session = verifySession(cookies.dreamcart_session);
  if (session && session.userId) {
    const userRow = db.prepare("SELECT * FROM users WHERE id = ?").get(session.userId);
    if (userRow) {
      req.user = sanitizeUser(userRow);
    }
  }
  next();
});

function requireAuth(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: "Please log in to continue." });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: "Admin login required." });
  }
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access only." });
  }
  next();
}

// Auth Endpoints
app.post("/api/auth/register", (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const phone = String(req.body.phone || "").trim();
  const city = String(req.body.city || "").trim();
  const address = String(req.body.address || "").trim();
  const password = String(req.body.password || "");

  if (!name || !email || !phone || password.length < 6) {
    return res.status(400).json({
      error: "Name, email, phone number, and a password of at least 6 characters are required."
    });
  }

  const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
  if (existing) {
    return res.status(409).json({ error: "An account with this email already exists." });
  }

  const now = new Date().toISOString();
  const result = db.prepare(`
    INSERT INTO users (name, email, phone, city, address, password_hash, role, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'customer', ?)
  `).run(name, email, phone, city, address, hashPassword(password), now);

  const user = sanitizeUser(
    db.prepare("SELECT * FROM users WHERE id = ?").get(result.lastInsertRowid)
  );
  setSessionCookie(res, user);
  res.status(201).json({ user });
});

app.post("/api/auth/login", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (!email || !password) {
    return res.status(400).json({ error: "Email and password are required." });
  }

  const userRow = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
  if (!userRow || !verifyPassword(password, userRow.password_hash)) {
    return res.status(401).json({ error: "Invalid email or password." });
  }

  const user = sanitizeUser(userRow);
  setSessionCookie(res, user);
  res.json({ user });
});

app.post("/api/auth/admin-login", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (!email || !password) {
    return res.status(400).json({ error: "Admin email and password are required." });
  }

  const userRow = db.prepare("SELECT * FROM users WHERE email = ? AND role = 'admin'").get(email);
  if (!userRow || !verifyPassword(password, userRow.password_hash)) {
    return res.status(401).json({ error: "Invalid admin credentials." });
  }

  const user = sanitizeUser(userRow);
  setSessionCookie(res, user);
  res.json({ user });
});

app.post("/api/auth/logout", (_req, res) => {
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  res.json({ user: req.user || null });
});

// Categories & Products Endpoints
app.get("/api/categories", (_req, res) => {
  const categories = db
    .prepare("SELECT id, name, icon, sort_order FROM categories ORDER BY sort_order ASC")
    .all();
  res.json({ categories });
});

app.get("/api/products", (req, res) => {
  const category = String(req.query.category || "").trim().toLowerCase();
  const search = String(req.query.search || "").trim().toLowerCase();
  const dealsOnly = req.query.deals === "1" || req.query.deals === "true";
  const sort = String(req.query.sort || "featured");

  let rows = db.prepare("SELECT * FROM products ORDER BY rowid ASC").all().map(mapProduct);

  if (category && category !== "all") {
    rows = rows.filter((p) => p.category.toLowerCase() === category);
  }
  if (dealsOnly) {
    rows = rows.filter((p) => p.oldPrice && p.oldPrice > p.price);
  }
  if (search) {
    const catMap = new Map(
      db.prepare("SELECT id, name FROM categories").all().map((c) => [c.id.toLowerCase(), c.name.toLowerCase()])
    );
    rows = rows.filter((p) => {
      const catName = catMap.get(p.category.toLowerCase()) || p.category.toLowerCase();
      return (
        p.title.toLowerCase().includes(search) ||
        p.description.toLowerCase().includes(search) ||
        catName.includes(search)
      );
    });
  }

  if (sort === "price-asc") {
    rows.sort((a, b) => a.price - b.price);
  } else if (sort === "price-desc") {
    rows.sort((a, b) => b.price - a.price);
  }

  res.json({ products: rows });
});

app.post("/api/products", requireAdmin, (req, res) => {
  const title = String(req.body.title || "").trim();
  const category = String(req.body.category || "").trim().toLowerCase();
  const price = Number(req.body.price);
  const oldPriceRaw = req.body.oldPrice;
  const oldPrice = oldPriceRaw !== null && oldPriceRaw !== "" && Number(oldPriceRaw) > 0
    ? Math.round(Number(oldPriceRaw))
    : null;
  const badge = req.body.badge ? String(req.body.badge).trim() : null;
  const description = String(req.body.description || "").trim();
  const art = String(req.body.art || "gift").trim();
  const stock = Number.isFinite(Number(req.body.stock)) ? Math.max(0, Math.round(Number(req.body.stock))) : 25;
  const images = Array.isArray(req.body.images) ? req.body.images : [];

  if (!title || !category || !description || !Number.isFinite(price) || price <= 0) {
    return res.status(400).json({ error: "Title, category, valid price, and description are required." });
  }

  const catExists = db.prepare("SELECT id FROM categories WHERE id = ?").get(category);
  if (!catExists) {
    return res.status(400).json({ error: "Selected category does not exist." });
  }

  const id = slugifyTitle(title);
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO products (id, title, category, price, old_price, badge, description, images_json, art, stock, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    title,
    category,
    Math.round(price),
    oldPrice,
    badge,
    description,
    JSON.stringify(images),
    art,
    stock,
    now
  );

  const created = mapProduct(db.prepare("SELECT * FROM products WHERE id = ?").get(id));
  res.status(201).json({ product: created });
});

app.put("/api/products/:id", requireAdmin, (req, res) => {
  const existing = db.prepare("SELECT * FROM products WHERE id = ?").get(req.params.id);
  if (!existing) {
    return res.status(404).json({ error: "Product not found." });
  }

  const title = String(req.body.title ?? existing.title).trim();
  const category = String(req.body.category ?? existing.category).trim().toLowerCase();
  const price = req.body.price !== undefined ? Math.round(Number(req.body.price)) : existing.price;
  const oldPriceRaw = req.body.oldPrice;
  const oldPrice =
    oldPriceRaw === undefined
      ? existing.old_price
      : oldPriceRaw !== null && oldPriceRaw !== "" && Number(oldPriceRaw) > 0
      ? Math.round(Number(oldPriceRaw))
      : null;
  const badge = req.body.badge === undefined ? existing.badge : req.body.badge ? String(req.body.badge).trim() : null;
  const description = String(req.body.description ?? existing.description).trim();
  const art = String(req.body.art ?? existing.art).trim();
  const stock =
    req.body.stock !== undefined ? Math.max(0, Math.round(Number(req.body.stock))) : existing.stock;
  const imagesJson =
    req.body.images !== undefined ? JSON.stringify(Array.isArray(req.body.images) ? req.body.images : []) : existing.images_json;

  if (!title || !category || !description || !Number.isFinite(price) || price <= 0) {
    return res.status(400).json({ error: "Title, category, valid price, and description are required." });
  }

  db.prepare(`
    UPDATE products
    SET title = ?, category = ?, price = ?, old_price = ?, badge = ?, description = ?, images_json = ?, art = ?, stock = ?
    WHERE id = ?
  `).run(title, category, price, oldPrice, badge, description, imagesJson, art, stock, req.params.id);

  const updated = mapProduct(db.prepare("SELECT * FROM products WHERE id = ?").get(req.params.id));
  res.json({ product: updated });
});

app.delete("/api/products/:id", requireAdmin, (req, res) => {
  const result = db.prepare("DELETE FROM products WHERE id = ?").run(req.params.id);
  if (result.changes === 0) {
    return res.status(404).json({ error: "Product not found." });
  }
  res.json({ ok: true });
});

app.post("/api/upload", requireAdmin, (req, res) => {
  upload.single("image")(req, res, (err) => {
    if (err) {
      return res.status(400).json({ error: err.message });
    }
    if (!req.file) {
      return res.status(400).json({ error: "No image file provided." });
    }
    res.status(201).json({ url: `uploads/${req.file.filename}` });
  });
});

// Orders & Checkout Endpoints
function hydrateOrders(orderRows) {
  if (!orderRows.length) return [];
  const itemStmt = db.prepare("SELECT * FROM order_items WHERE order_id = ? ORDER BY id ASC");
  return orderRows.map((o) => ({
    id: o.id,
    orderCode: o.order_code,
    userId: o.user_id,
    customerId: o.customer_id,
    name: o.customer_name,
    phone: o.customer_phone,
    city: o.customer_city,
    address: o.customer_address,
    paymentMethod: o.payment_method,
    subtotal: o.subtotal,
    deliveryFee: o.delivery_fee,
    total: o.total,
    status: o.status,
    createdAt: o.created_at,
    updatedAt: o.updated_at,
    items: itemStmt.all(o.id).map((it) => ({
      productId: it.product_id,
      title: it.product_title,
      unitPrice: it.unit_price,
      qty: it.qty,
      lineTotal: it.line_total
    }))
  }));
}

app.post("/api/orders", (req, res) => {
  const name = String(req.body.name || "").trim();
  const phone = String(req.body.phone || "").trim();
  const city = String(req.body.city || "").trim();
  const address = String(req.body.address || "").trim();
  const paymentMethod = String(req.body.paymentMethod || "Cash on Delivery").trim();
  const rawItems = Array.isArray(req.body.items) ? req.body.items : [];

  if (!name || !phone || !city || !address) {
    return res.status(400).json({ error: "Customer name, phone number, city, and address are required." });
  }
  if (rawItems.length === 0) {
    return res.status(400).json({ error: "Your cart is empty." });
  }

  const productStmt = db.prepare("SELECT * FROM products WHERE id = ?");
  const verifiedItems = [];
  for (const entry of rawItems) {
    const qty = Math.round(Number(entry.qty));
    if (!entry.productId || !Number.isFinite(qty) || qty < 1) {
      return res.status(400).json({ error: "Invalid cart item quantity." });
    }
    const product = productStmt.get(String(entry.productId));
    if (!product) {
      return res.status(400).json({ error: `Product "${entry.productId}" is no longer available.` });
    }
    verifiedItems.push({
      productId: product.id,
      title: product.title,
      unitPrice: product.price,
      qty,
      lineTotal: product.price * qty
    });
  }

  const subtotal = verifiedItems.reduce((sum, item) => sum + item.lineTotal, 0);
  const deliveryFee = subtotal >= FREE_DELIVERY_THRESHOLD ? 0 : DELIVERY_FEE;
  const total = subtotal + deliveryFee;
  const now = new Date().toISOString();
  const orderCode = `DC${Math.floor(100000 + Math.random() * 900000)}`;
  const userId = req.user ? req.user.id : null;

  let createdOrderId;
  db.exec("BEGIN");
  try {
    const custResult = db
      .prepare(
        "INSERT INTO customers (user_id, name, phone, city, address, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      )
      .run(userId, name, phone, city, address, now);

    const orderResult = db
      .prepare(`
        INSERT INTO orders (
          order_code, user_id, customer_id, customer_name, customer_phone, customer_city,
          customer_address, payment_method, subtotal, delivery_fee, total, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?, ?)
      `)
      .run(
        orderCode,
        userId,
        custResult.lastInsertRowid,
        name,
        phone,
        city,
        address,
        paymentMethod,
        subtotal,
        deliveryFee,
        total,
        now,
        now
      );

    createdOrderId = orderResult.lastInsertRowid;

    const itemInsert = db.prepare(`
      INSERT INTO order_items (order_id, product_id, product_title, unit_price, qty, line_total)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    const stockUpdate = db.prepare("UPDATE products SET stock = MAX(0, stock - ?) WHERE id = ?");

    for (const item of verifiedItems) {
      itemInsert.run(createdOrderId, item.productId, item.title, item.unitPrice, item.qty, item.lineTotal);
      stockUpdate.run(item.qty, item.productId);
    }

    if (userId) {
      db.prepare("UPDATE users SET phone = ?, city = ?, address = ? WHERE id = ?").run(
        phone,
        city,
        address,
        userId
      );
    }

    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    return res.status(500).json({ error: "Could not save order. Please try again." });
  }

  const savedOrder = hydrateOrders([db.prepare("SELECT * FROM orders WHERE id = ?").get(createdOrderId)])[0];
  res.status(201).json({ order: savedOrder });
});

app.get("/api/orders/my", requireAuth, (req, res) => {
  const rows = db
    .prepare("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC")
    .all(req.user.id);
  res.json({ orders: hydrateOrders(rows) });
});

app.get("/api/orders", requireAdmin, (req, res) => {
  const status = String(req.query.status || "").trim();
  const search = String(req.query.search || "").trim().toLowerCase();
  let rows = db.prepare("SELECT * FROM orders ORDER BY id DESC").all();

  if (status && status !== "All") {
    rows = rows.filter((o) => o.status === status);
  }
  if (search) {
    rows = rows.filter(
      (o) =>
        o.order_code.toLowerCase().includes(search) ||
        o.customer_name.toLowerCase().includes(search) ||
        o.customer_phone.toLowerCase().includes(search) ||
        o.customer_city.toLowerCase().includes(search)
    );
  }
  res.json({ orders: hydrateOrders(rows) });
});

app.patch("/api/orders/:id/status", requireAdmin, (req, res) => {
  const nextStatus = String(req.body.status || "").trim();
  if (!VALID_ORDER_STATUSES.includes(nextStatus)) {
    return res.status(400).json({ error: "Invalid order status." });
  }

  const existing = db.prepare("SELECT * FROM orders WHERE id = ?").get(Number(req.params.id));
  if (!existing) {
    return res.status(404).json({ error: "Order not found." });
  }

  const now = new Date().toISOString();
  db.prepare("UPDATE orders SET status = ?, updated_at = ? WHERE id = ?").run(
    nextStatus,
    now,
    existing.id
  );

  const updated = hydrateOrders([db.prepare("SELECT * FROM orders WHERE id = ?").get(existing.id)])[0];
  res.json({ order: updated });
});

// Admin Stats & Customers
app.get("/api/admin/stats", requireAdmin, (_req, res) => {
  const totalProducts = db.prepare("SELECT COUNT(*) AS cnt FROM products").get().cnt;
  const totalOrders = db.prepare("SELECT COUNT(*) AS cnt FROM orders").get().cnt;
  const pendingOrders = db.prepare("SELECT COUNT(*) AS cnt FROM orders WHERE status = 'Pending'").get().cnt;
  const deliveredOrders = db.prepare("SELECT COUNT(*) AS cnt FROM orders WHERE status = 'Delivered'").get().cnt;
  const totalUsers = db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'customer'").get().cnt;
  const totalCustomers = db.prepare("SELECT COUNT(*) AS cnt FROM customers").get().cnt;
  const revenueRow = db
    .prepare("SELECT COALESCE(SUM(total), 0) AS revenue FROM orders WHERE status != 'Cancelled'")
    .get();

  res.json({
    stats: {
      totalProducts,
      totalOrders,
      pendingOrders,
      deliveredOrders,
      totalUsers,
      totalCustomers,
      totalRevenue: revenueRow.revenue
    }
  });
});

app.get("/api/admin/customers", requireAdmin, (_req, res) => {
  const customers = db
    .prepare(`
      SELECT
        c.id, c.user_id, c.name, c.phone, c.city, c.address, c.created_at,
        COUNT(o.id) AS order_count,
        COALESCE(SUM(CASE WHEN o.status != 'Cancelled' THEN o.total ELSE 0 END), 0) AS total_spent
      FROM customers c
      LEFT JOIN orders o ON o.customer_id = c.id
      GROUP BY c.id
      ORDER BY c.id DESC
    `)
    .all();

  const users = db
    .prepare("SELECT id, name, email, phone, city, role, created_at FROM users WHERE role = 'customer' ORDER BY id DESC")
    .all();

  res.json({ customers, users });
});

// Route /admin -> admin.html
app.get("/admin", (_req, res) => {
  res.sendFile(path.join(__dirname, "admin.html"));
});

// Static assets from Dreamcart folder
app.use(express.static(__dirname));

app.listen(PORT, "127.0.0.1", () => {
  console.log(`Dreamcart.pk server running at http://127.0.0.1:${PORT}`);
});
