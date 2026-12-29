
const COOKIE = "asd_admin";
const enc = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers
    }
  });
}

function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return b64(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}

function readCookie(req) {
  const cookie = req.headers.get("Cookie") || "";
  const found = cookie.split(";").map(x => x.trim())
    .find(x => x.startsWith(COOKIE + "="));
  return found ? found.slice(COOKIE.length + 1) : null;
}

async function valid(req, env) {
  const token = readCookie(req);
  if (!token || !env.ADMIN_PASSWORD) return null;

  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;

  const expected = await sign(payload, env.ADMIN_PASSWORD);
  if (sig !== expected) return null;

  try {
    const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
    const data = JSON.parse(atob(normalized));
    return data.exp > Date.now() ? data : null;
  } catch {
    return null;
  }
}

function sessionCookie(payload, sig) {
  return `${COOKIE}=${payload}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/`;
}

async function makeSession(user, env) {
  const payload = b64(enc.encode(JSON.stringify({
    uid: user.id || user.uid,
    username: user.username,
    role: user.role,
    exp: Date.now() + 60 * 60 * 1000
  })));

  const sig = await sign(payload, env.ADMIN_PASSWORD);
  return sessionCookie(payload, sig);
}

async function ensureUsersTable(db) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS admin_users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'Employee',
    permissions TEXT NOT NULL DEFAULT '{}',
    active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
  )`).run();
}

async function hashPassword(password, saltText) {
  const salt = saltText
    ? Uint8Array.from(atob(saltText), c => c.charCodeAt(0))
    : crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256);

  return {
    salt: btoa(String.fromCharCode(...salt)),
    hash: b64(bits)
  };
}

async function passwordMatches(password, stored) {
  try {
    const [salt, hash] = String(stored).split(":");
    const got = await hashPassword(password, salt);
    return got.hash === hash;
  } catch {
    return false;
  }
}

function hasPermission(user, module, action = "view") {
  if (!user) return false;
  if (user.role === "Admin") return true;

  let perms = {};
  try {
    perms = JSON.parse(user.permissions || "{}");
  } catch {}

  return perms["*"] === true ||
    perms[module] === true ||
    perms[module]?.[action] === true ||
    (action === "manage" && perms[module]?.manage === true);
}

function permissionFor(path, method) {
  const action =
    method === "GET" ? "view" :
    method === "POST" ? "add" :
    method === "DELETE" ? "delete" : "edit";

  if (path.startsWith("/api/users")) return ["users", "manage"];
  if (path === "/api/settings") return ["settings", action === "view" ? "view" : "edit"];
  if (path === "/api/orders") return ["orders", action];
  if (path === "/api/retail-bills") return ["billing", action];

  if ([
    "/api/purchases", "/api/purchase-returns",
    "/api/supplier-payments", "/api/supplier-ledger"
  ].includes(path)) return ["purchases", action];

  if (path === "/api/suppliers") return ["suppliers", action];
  if (path === "/api/products") return ["products", action];

  return ["dashboard", "view"];
}

function requireText(value, max = 300) {
  return typeof value === "string" &&
    value.trim().length > 0 &&
    value.trim().length <= max;
}

function validQuantity(value) {
  return Number.isInteger(Number(value)) &&
    Number(value) >= 0 &&
    Number(value) <= 1000000;
}

async function ensureRetailBillPaymentColumns(db) {
  const info = await db.prepare("PRAGMA table_info(retail_bills)").all();
  const columns = new Set((info.results || []).map(c => c.name));

  if (!columns.has("payment_mode")) {
    await db.prepare("ALTER TABLE retail_bills ADD COLUMN payment_mode TEXT NOT NULL DEFAULT 'Cash'").run();
  }

  if (!columns.has("paid_amount")) {
    await db.prepare("ALTER TABLE retail_bills ADD COLUMN paid_amount REAL NOT NULL DEFAULT 0").run();
  }

  if (!columns.has("balance_amount")) {
    await db.prepare("ALTER TABLE retail_bills ADD COLUMN balance_amount REAL NOT NULL DEFAULT 0").run();
  }

  if (!columns.has("payment_recorded")) {
    await db.prepare("ALTER TABLE retail_bills ADD COLUMN payment_recorded INTEGER NOT NULL DEFAULT 0").run();
  }

  if (!columns.has("loyalty_points_redeemed")) {
    await db.prepare("ALTER TABLE retail_bills ADD COLUMN loyalty_points_redeemed INTEGER NOT NULL DEFAULT 0").run();
  }

  if (!columns.has("loyalty_discount")) {
    await db.prepare("ALTER TABLE retail_bills ADD COLUMN loyalty_discount REAL NOT NULL DEFAULT 0").run();
  }
}

async function getOrCreateCustomer(env, name, phone) {
  const cleanPhone = String(phone || '').replace(/\D/g, '');

  if (!cleanPhone) {
    throw new Error('Customer mobile number is required');
  }

  const now = Date.now();

  let customer = await env.DB.prepare(
    'SELECT id FROM customers WHERE phone = ?'
  ).bind(cleanPhone).first();

  if (!customer) {
    const id = crypto.randomUUID();

    await env.DB.prepare(`
      INSERT OR IGNORE INTO customers
      (id, name, phone, points_balance, credit_balance, created_at, updated_at)
      VALUES (?, ?, ?, 0, 0, ?, ?)
    `).bind(
      id,
      String(name || ''),
      cleanPhone,
      now,
      now
    ).run();

    customer = await env.DB.prepare(
      'SELECT id FROM customers WHERE phone = ?'
    ).bind(cleanPhone).first();
  }

  if (!customer) {
    throw new Error('Customer could not be saved');
  }

  await env.DB.prepare(`
    UPDATE customers
    SET name = CASE WHEN ? != '' THEN ? ELSE name END,
        updated_at = ?
    WHERE id = ?
  `).bind(
    String(name || ''),
    String(name || ''),
    now,
    customer.id
  ).run();

  return customer.id;
}

async function awardLoyaltyPoints(
  env,
  customerId,
  eligibleAmount,
  billType,
  billId,
  createdBy = ''
) {
  const points = Math.floor(
    Math.max(0, Number(eligibleAmount) || 0) / 50
  );

  if (!customerId || !billId || points <= 0) {
    return 0;
  }

  const now = Date.now();
  const referenceKey = `earn:${billType}:${billId}`;

  const result = await env.DB.prepare(`
    INSERT OR IGNORE INTO loyalty_transactions
    (
      id, customer_id, transaction_type, points_change,
      bill_type, bill_id, reference_key,
      description, created_by, created_at
    )
    VALUES (?, ?, 'EARN', ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    crypto.randomUUID(),
    customerId,
    points,
    billType,
    billId,
    referenceKey,
    `Points earned on ${billType} bill`,
    createdBy,
    now
  ).run();

  if (result.meta.changes > 0) {
    await env.DB.prepare(`
      UPDATE customers
      SET points_balance = points_balance + ?,
          updated_at = ?
      WHERE id = ?
    `).bind(points, now, customerId).run();

    return points;
  }

  return 0;
}

// REDEEM LOYALTY POINTS HELPER
async function redeemLoyaltyPoints(
  env,
  customerId,
  points,
  billId,
  createdBy = ''
) {
  points = Math.floor(Number(points) || 0);

  if (!customerId || !billId || points <= 0) {
    throw new Error("Invalid loyalty redemption.");
  }

  const now = Date.now();
  const referenceKey = `redeem:retail:${billId}`;

  const result = await env.DB.prepare(`
    UPDATE customers
    SET points_balance = points_balance - ?,
        updated_at = ?
    WHERE id = ?
      AND points_balance >= ?
  `).bind(points, now, customerId, points).run();

  if (result.meta.changes !== 1) {
    throw new Error("Insufficient loyalty points.");
  }

  try {
    await env.DB.prepare(`
      INSERT INTO loyalty_transactions
      (
        id, customer_id, transaction_type, points_change,
        bill_type, bill_id, reference_key,
        description, created_by, created_at
      )
      VALUES (?, ?, 'REDEEM', ?, 'retail', ?, ?, ?, ?, ?)
    `).bind(
      crypto.randomUUID(),
      customerId,
      -points,
      billId,
      referenceKey,
      "Points redeemed on retail bill",
      createdBy,
      now
    ).run();
  } catch (e) {
    await env.DB.prepare(`
      UPDATE customers
      SET points_balance = points_balance + ?,
          updated_at = ?
      WHERE id = ?
    `).bind(points, Date.now(), customerId).run();

    throw e;
  }

  return points;
}

export default {
  async fetch(req, env) {
    try {
      const url = new URL(req.url);
      const path = url.pathname;

      if (!path.startsWith("/api/")) {
        return env.ASSETS.fetch(req);
      }

      if (!env.DB) {
        return json({ error: "D1 database is not configured" }, 500);
      }
      // CUSTOMER LOYALTY POINTS BALANCE
      if (path === "/api/customer-loyalty" && req.method === "GET") {
        const phone = String(url.searchParams.get("phone") || "")
          .replace(/\D/g, "");

        if (phone.length < 10) {
          return json({ error: "Enter a valid mobile number." }, 400);
        }

        const customer = await env.DB.prepare(`
          SELECT id, name, phone, points_balance
          FROM customers
          WHERE phone = ?
        `).bind(phone).first();

        return json({
          ok: true,
          customer: customer || null,
          points_balance: Number(customer?.points_balance || 0)
        });
      }
      // PUBLIC: Website settings
      if (path === "/api/settings" && req.method === "GET") {
        const { results = [] } = await env.DB.prepare(
          "SELECT setting_key,setting_value FROM website_settings"
        ).all();

        const settings = {};
        for (const row of results) {
          settings[row.setting_key] = row.setting_value;
        }
        return json({ settings });
      }

      // PUBLIC: Products
      if (path === "/api/products" && req.method === "GET") {
        const { results = [] } = await env.DB.prepare(
          "SELECT id,name,price,image,category,quantity,price_slabs,created_at FROM products ORDER BY created_at DESC"
        ).all();
        return json({ products: results });
      }

      // PUBLIC: Customer order
      if (path === "/api/orders" && req.method === "POST") {
        return await createCustomerOrder(req, env);
      }

      // LOGIN
      if (path === "/api/login" && req.method === "POST") {
        const body = await req.json();
        await ensureUsersTable(env.DB);

        const username = String(body.username || "admin").trim();
        const password = String(body.password || "");
        console.log("LOGIN DEBUG:", {
  username,
  hasPassword: !!password,
  hasAdminPassword: !!env.ADMIN_PASSWORD,
  hasAdminUsername: !!env.ADMIN_USERNAME
});
        if (!password || password.length > 200) {
          return json({ error: "Enter User ID and password." }, 400);
        }

        let user = await env.DB.prepare(
          "SELECT * FROM admin_users WHERE username=? AND active=1"
        ).bind(username).first();

        // First-time Admin bootstrap using Cloudflare secret
        if (!user &&
            username === (env.ADMIN_USERNAME || "admin") &&
            env.ADMIN_PASSWORD &&
            password === env.ADMIN_PASSWORD) {
          const h = await hashPassword(password);
          const id = crypto.randomUUID();

          await env.DB.prepare(`
            INSERT OR IGNORE INTO admin_users
            (id,username,password_hash,role,permissions,active,created_at)
            VALUES (?,?,?,?,?,1,?)
          `).bind(
            id, username, h.salt + ":" + h.hash,
            "Admin", "{}", Date.now()
          ).run();

          user = await env.DB.prepare(
            "SELECT * FROM admin_users WHERE username=? AND active=1"
          ).bind(username).first();
        }

        // Legacy Admin fallback only when the Admin table is empty
        if (!user && username === "admin" &&
            env.ADMIN_PASSWORD && password === env.ADMIN_PASSWORD) {
          const count = await env.DB.prepare(
            "SELECT COUNT(*) AS n FROM admin_users"
          ).first();

          if (Number(count?.n || 0) === 0) {
            user = {
              id: "legacy-admin",
              username: "admin",
              role: "Admin",
              permissions: "{}",
              active: 1
            };
          }
        }

        if (user && user.id !== "legacy-admin") {
          if (!(await passwordMatches(password, user.password_hash))) {
            user = null;
          }
        }

        if (!user || !user.active) {
          return json({ error: "Incorrect User ID or password." }, 401);
        }

        return json({
          ok: true,
          user: { username: user.username, role: user.role }
        }, 200, {
          "set-cookie": await makeSession(user, env)
        });
      }

      // LOGOUT
      if (path === "/api/logout" && req.method === "POST") {
        return json({ ok: true }, 200, {
          "set-cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
        });
      }

      // CURRENT USER
      if (path === "/api/me" && req.method === "GET") {
        const session = await valid(req, env);
        if (!session) return json({ error: "Login required" }, 401);
        return json({
          ok: true,
          user: { username: session.username, role: session.role }
        });
      }

      // SESSION RENEWAL
      if (path === "/api/session" && req.method === "POST") {
        const session = await valid(req, env);
        if (!session) return json({ error: "Session expired" }, 401);

        return json({ ok: true }, 200, {
          "set-cookie": await makeSession(session, env)
        });
      }

      // Protected routes continue in Part 2.

    
      // USER MANAGEMENT: Admin only
      await ensureUsersTable(env.DB);

      const session = await valid(req, env);
      if (!session) return json({ error: "Please login first." }, 401);

      const currentUser = session.uid === "legacy-admin"
        ? {
            id: "legacy-admin",
            username: "admin",
            role: "Admin",
            permissions: "{}",
            active: 1
          }
        : await env.DB.prepare(
            "SELECT * FROM admin_users WHERE id=? AND active=1"
          ).bind(session.uid).first();

      if (!currentUser) {
        return json({ error: "User disabled or deleted. Login again." }, 401);
      }

      if (path.startsWith("/api/users")) {
        if (currentUser.role !== "Admin") {
          return json({ error: "Only Admin can manage users." }, 403);
        }

        if (path === "/api/users" && req.method === "GET") {
          const { results = [] } = await env.DB.prepare(
            "SELECT id,username,role,permissions,active,created_at FROM admin_users ORDER BY created_at DESC"
          ).all();

          return json({
            users: results.map(u => ({
              ...u,
              permissions: (() => {
                try { return JSON.parse(u.permissions || "{}"); }
                catch { return {}; }
              })()
            }))
          });
        }

        if (path === "/api/users" && req.method === "POST") {
          const p = await req.json();
          const username = String(p.username || "").trim();
          const password = String(p.password || "");
          const role = String(p.role || "Employee");

          if (!requireText(username, 60) ||
              password.length < 8 || password.length > 200 ||
              !["Manager", "Employee", "Other"].includes(role)) {
            return json({
              error: "Enter User ID, password (minimum 8 characters), and valid role."
            }, 400);
          }

          const exists = await env.DB.prepare(
            "SELECT id FROM admin_users WHERE username=?"
          ).bind(username).first();

          if (exists) return json({ error: "This User ID already exists." }, 409);

          const h = await hashPassword(password);
          const id = crypto.randomUUID();

          await env.DB.prepare(`
            INSERT INTO admin_users
            (id,username,password_hash,role,permissions,active,created_at)
            VALUES (?,?,?,?,?,1,?)
          `).bind(
            id, username, h.salt + ":" + h.hash,
            role, JSON.stringify(p.permissions || {}), Date.now()
          ).run();

          return json({ ok: true, id, message: "User created." });
        }

        if (path === "/api/users" && req.method === "PUT") {
          const p = await req.json();
          if (!requireText(p.id, 100)) {
            return json({ error: "User ID required." }, 400);
          }
          if (p.id === "legacy-admin") {
            return json({ error: "Bootstrap Admin is managed through Cloudflare secrets." }, 400);
          }

          const changes = [];
          const values = [];

          if (p.role !== undefined) {
            if (!["Manager", "Employee", "Other"].includes(p.role)) {
              return json({ error: "Invalid role." }, 400);
            }
            changes.push("role=?");
            values.push(p.role);
          }

          if (p.permissions !== undefined) {
            changes.push("permissions=?");
            values.push(JSON.stringify(p.permissions));
          }

          if (p.active !== undefined) {
            changes.push("active=?");
            values.push(p.active ? 1 : 0);
          }

          if (p.password !== undefined && String(p.password).length) {
            if (String(p.password).length < 8 || String(p.password).length > 200) {
              return json({ error: "Password must be 8 to 200 characters." }, 400);
            }
            const h = await hashPassword(String(p.password));
            changes.push("password_hash=?");
            values.push(h.salt + ":" + h.hash);
          }

          if (!changes.length) return json({ error: "No changes provided." }, 400);

          values.push(p.id);
          const result = await env.DB.prepare(
            `UPDATE admin_users SET ${changes.join(",")} WHERE id=?`
          ).bind(...values).run();

          if (!result.meta.changes) return json({ error: "User not found." }, 404);
          return json({ ok: true, message: "User updated." });
        }

        if (path === "/api/users" && req.method === "DELETE") {
          const id = url.searchParams.get("id");
          if (!id) return json({ error: "User ID required." }, 400);
          if (id === currentUser.id || id === "legacy-admin") {
            return json({ error: "You cannot delete this Admin account." }, 400);
          }

          const result = await env.DB.prepare(
            "DELETE FROM admin_users WHERE id=?"
          ).bind(id).run();

          if (!result.meta.changes) return json({ error: "User not found." }, 404);
          return json({ ok: true, message: "User deleted." });
        }

        return json({ error: "Not found." }, 404);
      }

      // SERVER-SIDE PERMISSION CHECK
      const [moduleName, actionName] = permissionFor(path, req.method);
      if (!hasPermission(currentUser, moduleName, actionName)) {
        return json({
          error: `Permission denied: ${moduleName} ${actionName}`
        }, 403);
      }

      // PRODUCTS: ADD
      if (path === "/api/products" && req.method === "POST") {
        const p = await req.json();

        if (!requireText(p.name, 200)) {
          return json({ error: "Product name is required." }, 400);
        }

        const price = Number(p.price);
        const quantity = Number(p.quantity ?? 0);
        const priceSlabs = Array.isArray(p.price_slabs)
  ? p.price_slabs
  : [];

if (priceSlabs.length > 20) {
  return json({ error: "Maximum 20 price slabs allowed." }, 400);
}

let previousMinQty = 1;
let previousSlabPrice = price;

for (const slab of priceSlabs) {
  const minQty = Number(slab.min_qty);
  const slabPrice = Number(slab.price);

  if (
    !Number.isInteger(minQty) ||
    minQty < 2 ||
    minQty <= previousMinQty ||
    !Number.isFinite(slabPrice) ||
    slabPrice < 0 ||
    slabPrice > previousSlabPrice
  ) {
    return json({ error: "Invalid wholesale price slab. Quantity must increase and price must decrease or stay the same." }, 400);
  }

  previousMinQty = minQty;
  previousSlabPrice = slabPrice;
}
  
        if (!Number.isFinite(price) || price < 0 ||
            !validQuantity(quantity)) {
          return json({ error: "Invalid product price or quantity." }, 400);
        }

        const id = crypto.randomUUID();
        await env.DB.prepare(`
          INSERT INTO products (id,name,price,image,category,quantity,price_slabs,created_at)
          VALUES (?,?,?,?,?,?,?,?)
        `).bind(
          id,
          p.name.trim(),
          String(price),
          String(p.image || ""),
          String(p.category || "Other Products"),
          quantity,
          JSON.stringify(priceSlabs),
          Date.now()
        ).run();

        return json({ ok: true, id, message: "Product added." });
      }

      // PRODUCTS: EDIT
      if (path === "/api/products" && req.method === "PUT") {
        const p = await req.json();

        if (!requireText(p.id, 100) || !requireText(p.name, 200)) {
          return json({ error: "Product ID and name are required." }, 400);
        }

        const price = Number(p.price);
        const quantity = Number(p.quantity);

        const priceSlabs = Array.isArray(p.price_slabs)
  ? p.price_slabs
  : [];

if (priceSlabs.length > 20) {
  return json({ error: "Maximum 20 price slabs allowed." }, 400);
}

let previousMinQty = 1;
let previousSlabPrice = price;

for (const slab of priceSlabs) {
  const minQty = Number(slab.min_qty);
  const slabPrice = Number(slab.price);

  if (
    !Number.isInteger(minQty) ||
    minQty < 2 ||
    minQty <= previousMinQty ||
    !Number.isFinite(slabPrice) ||
    slabPrice < 0 ||
    slabPrice > previousSlabPrice
  ) {
    return json({ error: "Invalid wholesale price slab. Quantity must increase and price must decrease or stay the same." }, 400);
  }

  previousMinQty = minQty;
  previousSlabPrice = slabPrice;
}
        if (!Number.isFinite(price) || price < 0 ||
            !validQuantity(quantity)) {
          return json({ error: "Invalid price or quantity." }, 400);
        }

        const result = await env.DB.prepare(`
          UPDATE products
          SET name=?,price=?,image=?,category=?,quantity=?,price_slabs=?
          WHERE id=?
        `).bind(
          p.name.trim(),
          String(price),
          String(p.image || ""),
          String(p.category || "Other Products"),
          quantity,
          JSON.stringify(priceSlabs),
          p.id
        ).run();

        if (!result.meta.changes) return json({ error: "Product not found." }, 404);
        return json({ ok: true, message: "Product updated." });
      }

      // PRODUCTS: DELETE
      if (path === "/api/products" && req.method === "DELETE") {
        const id = url.searchParams.get("id");
        if (!id) return json({ error: "Product ID required." }, 400);

        const product = await env.DB.prepare(
          "SELECT id FROM products WHERE id=?"
        ).bind(id).first();

        if (!product) return json({ error: "Product not found." }, 404);

        const used = await env.DB.prepare(`
          SELECT
            (SELECT COUNT(*) FROM purchase_items WHERE product_id=?) +
            (SELECT COUNT(*) FROM purchase_return_items WHERE product_id=?) AS n
        `).bind(id, id).first();

        if (Number(used?.n || 0) > 0) {
          return json({
            error: "This product has purchase history or return records. Keep it instead of deleting it."
          }, 409);
        }

        await env.DB.prepare("DELETE FROM products WHERE id=?").bind(id).run();
        return json({ ok: true, message: "Product deleted." });
      }

      // VIEW ORDERS
      if (path === "/api/orders" && req.method === "GET") {
        const { results = [] } = await env.DB.prepare(
          "SELECT * FROM orders ORDER BY created_at DESC"
        ).all();

        return json({
          orders: results.map(o => ({
            ...o,
            items: JSON.parse(o.items_json || "[]")
          }))
        });
      }

      // UPDATE ORDER STATUS / CANCEL
      if (path === "/api/orders" && req.method === "PUT") {
        const p = await req.json();
        if (!requireText(p.id, 100) || !requireText(p.status, 30)) {
          return json({ error: "Order ID and status are required." }, 400);
        }

        const allowed = [
          "Pending", "Confirmed", "Processing",
          "Shipped", "Delivered", "Cancelled"
        ];
        if (!allowed.includes(p.status)) {
          return json({ error: "Invalid order status." }, 400);
        }

        const order = await env.DB.prepare(
          "SELECT * FROM orders WHERE id=?"
        ).bind(p.id).first();

        if (!order) return json({ error: "Order not found." }, 404);

        if (order.status === "Cancelled" && p.status !== "Cancelled") {
          return json({ error: "Cancelled order cannot be reopened." }, 400);
        }

        if (p.status === "Cancelled" && order.status !== "Cancelled") {
          const statements = [];
          if (Number(order.stock_deducted) === 1 &&
              Number(order.stock_restored) === 0) {
            for (const item of JSON.parse(order.items_json || "[]")) {
              statements.push(env.DB.prepare(
                "UPDATE products SET quantity=quantity+? WHERE id=?"
              ).bind(Number(item.quantity) || 0, item.id));
            }
            statements.push(env.DB.prepare(
              "UPDATE orders SET status='Cancelled',stock_restored=1 WHERE id=?"
            ).bind(p.id));
          } else {
            statements.push(env.DB.prepare(
              "UPDATE orders SET status='Cancelled' WHERE id=?"
            ).bind(p.id));
          }
          await env.DB.batch(statements);
          return json({ ok: true, message: "Order cancelled; stock restored where applicable." });
        }

        await env.DB.prepare(
          "UPDATE orders SET status=? WHERE id=?"
        ).bind(p.status, p.id).run();

        return json({ ok: true, message: "Order status updated." });
      }

      // More API routes continue in Part 3.

    
      // SUPPLIERS: LIST
      if (path === "/api/suppliers" && req.method === "GET") {
        const { results = [] } = await env.DB.prepare(
          "SELECT * FROM suppliers ORDER BY name ASC"
        ).all();
        return json({ suppliers: results });
      }

      // SUPPLIERS: ADD
      if (path === "/api/suppliers" && req.method === "POST") {
        const p = await req.json();
        if (!requireText(p.name, 200)) {
          return json({ error: "Supplier name is required." }, 400);
        }

        const opening = Number(p.opening_balance || 0);
        if (!Number.isFinite(opening) || opening < 0) {
          return json({ error: "Invalid opening balance." }, 400);
        }

        const id = crypto.randomUUID();
        await env.DB.prepare(`
          INSERT INTO suppliers
          (id,name,phone,email,address,opening_balance,created_at)
          VALUES (?,?,?,?,?,?,?)
        `).bind(
          id, p.name.trim(),
          String(p.phone || "").trim().slice(0,25),
          String(p.email || "").trim().slice(0,150),
          String(p.address || "").trim().slice(0,500),
          opening, Date.now()
        ).run();

        return json({ ok: true, id, message: "Supplier added." });
      }

      // SUPPLIERS: EDIT
      if (path === "/api/suppliers" && req.method === "PUT") {
        const p = await req.json();
        if (!requireText(p.id, 100) || !requireText(p.name, 200)) {
          return json({ error: "Supplier ID and name are required." }, 400);
        }

        const opening = Number(p.opening_balance || 0);
        if (!Number.isFinite(opening) || opening < 0) {
          return json({ error: "Invalid opening balance." }, 400);
        }

        const result = await env.DB.prepare(`
          UPDATE suppliers SET name=?,phone=?,email=?,address=?,opening_balance=?
          WHERE id=?
        `).bind(
          p.name.trim(),
          String(p.phone || "").trim(),
          String(p.email || "").trim(),
          String(p.address || "").trim(),
          opening,
          p.id
        ).run();

        if (!result.meta.changes) return json({ error: "Supplier not found." }, 404);
        return json({ ok: true, message: "Supplier updated." });
      }

      // SUPPLIERS: DELETE
      if (path === "/api/suppliers" && req.method === "DELETE") {
        const id = url.searchParams.get("id");
        if (!id) return json({ error: "Supplier ID required." }, 400);

        const supplier = await env.DB.prepare(
          "SELECT id FROM suppliers WHERE id=?"
        ).bind(id).first();

        if (!supplier) return json({ error: "Supplier not found." }, 404);

        await env.DB.batch([
          env.DB.prepare(
            "UPDATE purchases SET supplier_id=NULL WHERE supplier_id=?"
          ).bind(id),
          env.DB.prepare(
            "DELETE FROM supplier_payments WHERE supplier_id=?"
          ).bind(id),
          env.DB.prepare(
            "DELETE FROM suppliers WHERE id=?"
          ).bind(id)
        ]);

        return json({
          ok: true,
          message: "Supplier deleted. Purchase history retained."
        });
      }

      // PURCHASE ENTRY
      if (path === "/api/purchases" && req.method === "POST") {
        const p = await req.json();

        if (!requireText(p.purchase_date, 20) ||
            !Array.isArray(p.items) || !p.items.length || p.items.length > 50) {
          return json({ error: "Purchase date and products are required." }, 400);
        }

        if (p.supplier_id) {
          const supplier = await env.DB.prepare(
            "SELECT id FROM suppliers WHERE id=?"
          ).bind(p.supplier_id).first();
          if (!supplier) return json({ error: "Supplier not found." }, 404);
        }

        const invoiceFile = String(p.invoice_file || "");
        if (invoiceFile.length > 520000) {
          return json({ error: "Invoice file is too large." }, 413);
        }

        const otherCost = Number(p.other_cost || 0);
        const paid = Number(p.paid_amount || 0);
        if (!Number.isFinite(otherCost) || otherCost < 0 ||
            !Number.isFinite(paid) || paid < 0) {
          return json({ error: "Invalid purchase amount." }, 400);
        }

        const items = [];
        const stock = new Map();
        let subtotal = 0, discountTotal = 0, gstTotal = 0;

        for (const item of p.items) {
          if (!requireText(item.product_id, 100)) {
            return json({ error: "Invalid product." }, 400);
          }

          const qty = Number(item.quantity);
          const rate = Number(item.purchase_rate);
          const selling = Number(item.selling_price || 0);
          const discount = Number(item.discount || 0);
          const gstRate = Number(item.gst_rate || 0);

          if (!Number.isInteger(qty) || qty < 1 ||
              !Number.isFinite(rate) || rate < 0 ||
              !Number.isFinite(selling) || selling < 0 ||
              !Number.isFinite(discount) || discount < 0 ||
              !Number.isFinite(gstRate) || gstRate < 0 || gstRate > 100) {
            return json({ error: "Invalid purchase item values." }, 400);
          }

          const product = await env.DB.prepare(
            "SELECT id,name FROM products WHERE id=?"
          ).bind(item.product_id).first();

          if (!product) return json({ error: "Product not found." }, 404);

          const gross = qty * rate;
          if (discount > gross) {
            return json({ error: "Discount cannot exceed item amount." }, 400);
          }

          const taxable = gross - discount;
          const gst = taxable * gstRate / 100;
          const lineTotal = taxable + gst;

          subtotal += gross;
          discountTotal += discount;
          gstTotal += gst;
          stock.set(product.id, (stock.get(product.id) || 0) + qty);

          items.push({
            id: crypto.randomUUID(),
            product_id: product.id,
            product_name: product.name,
            quantity: qty,
            purchase_rate: rate,
            selling_price: selling,
            discount,
            gst_rate: gstRate,
            line_total: lineTotal
          });
        }

        const grandTotal = subtotal - discountTotal + gstTotal + otherCost;
        if (paid > grandTotal + 0.000001) {
          return json({ error: "Paid amount cannot exceed purchase total." }, 400);
        }

        const balance = Math.max(0, grandTotal - paid);
        const purchaseId = crypto.randomUUID();
        const now = Date.now();
        const statements = [];

        statements.push(env.DB.prepare(`
          INSERT INTO purchases (
            id,supplier_id,invoice_number,purchase_date,invoice_file,
            subtotal,discount_total,gst_total,other_cost,grand_total,
            paid_amount,balance_amount,payment_mode,notes,status,
            stock_added,created_at
          ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        `).bind(
          purchaseId, p.supplier_id || null,
          String(p.invoice_number || "").trim().slice(0,100),
          p.purchase_date, invoiceFile,
          subtotal, discountTotal, gstTotal, otherCost,
          grandTotal, paid, balance,
          String(p.payment_mode || "").trim().slice(0,50),
          String(p.notes || "").trim().slice(0,1000),
          "received", 1, now
        ));

        for (const item of items) {
          statements.push(env.DB.prepare(`
            INSERT INTO purchase_items (
              id,purchase_id,product_id,product_name,quantity,
              purchase_rate,selling_price,discount,gst_rate,line_total
            ) VALUES (?,?,?,?,?,?,?,?,?,?)
          `).bind(
            item.id, purchaseId, item.product_id, item.product_name,
            item.quantity, item.purchase_rate, item.selling_price,
            item.discount, item.gst_rate, item.line_total
          ));
        }

        for (const [productId, qty] of stock) {
          const item = items.find(x => x.product_id === productId);
          statements.push(env.DB.prepare(`
            UPDATE products
            SET quantity=quantity+?, price=COALESCE(?,price)
            WHERE id=?
          `).bind(
            qty,
            item.selling_price > 0 ? String(item.selling_price) : null,
            productId
          ));
        }

        if (paid > 0 && p.supplier_id) {
          statements.push(env.DB.prepare(`
            INSERT INTO supplier_payments
            (id,supplier_id,purchase_id,amount,payment_mode,payment_date,notes,created_at)
            VALUES (?,?,?,?,?,?,?,?)
          `).bind(
            crypto.randomUUID(), p.supplier_id, purchaseId,
            paid, String(p.payment_mode || "").trim(),
            p.purchase_date, "Payment recorded with purchase", now
          ));
        }

        await env.DB.batch(statements);
        return json({
          ok: true,
          purchase_id: purchaseId,
          subtotal,
          discount_total: discountTotal,
          gst_total: gstTotal,
          grand_total: grandTotal,
          paid_amount: paid,
          balance_amount: balance,
          message: "Purchase saved and stock increased."
        });
      }

      // PURCHASE HISTORY: LIST
      if (path === "/api/purchases" && req.method === "GET") {
        const { results = [] } = await env.DB.prepare(`
          SELECT p.*,s.name AS supplier_name
          FROM purchases p
          LEFT JOIN suppliers s ON s.id=p.supplier_id
          ORDER BY p.created_at DESC LIMIT 200
        `).all();

        const { results: items = [] } = await env.DB.prepare(
          "SELECT * FROM purchase_items"
        ).all();

        const { results: returns = [] } = await env.DB.prepare(
          "SELECT * FROM purchase_returns ORDER BY created_at DESC"
        ).all();

        return json({
          purchases: results.map(p => ({
            ...p,
            items: items.filter(i => i.purchase_id === p.id),
            returns: returns.filter(r => r.purchase_id === p.id)
          }))
        });
      }

      // PURCHASE HISTORY: EDIT BASIC DETAILS
      if (path === "/api/purchases" && req.method === "PUT") {
        const p = await req.json();
        if (!requireText(p.id, 100) || !requireText(p.purchase_date, 20)) {
          return json({ error: "Purchase ID and date are required." }, 400);
        }

        if (p.supplier_id) {
          const supplier = await env.DB.prepare(
            "SELECT id FROM suppliers WHERE id=?"
          ).bind(p.supplier_id).first();
          if (!supplier) return json({ error: "Supplier not found." }, 404);
        }

        const result = await env.DB.prepare(`
          UPDATE purchases
          SET supplier_id=?,invoice_number=?,purchase_date=?,notes=?
          WHERE id=?
        `).bind(
          p.supplier_id || null,
          String(p.invoice_number || ""),
          p.purchase_date,
          String(p.notes || ""),
          p.id
        ).run();

        if (!result.meta.changes) return json({ error: "Purchase not found." }, 404);
        return json({ ok: true, message: "Purchase details updated." });
      }

      // PURCHASE DELETE
      if (path === "/api/purchases" && req.method === "DELETE") {
        const id = url.searchParams.get("id");
        if (!id) return json({ error: "Purchase ID required." }, 400);

        const purchase = await env.DB.prepare(
          "SELECT * FROM purchases WHERE id=?"
        ).bind(id).first();
        if (!purchase) return json({ error: "Purchase not found." }, 404);

        const returned = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM purchase_returns WHERE purchase_id=?"
        ).bind(id).first();

        if (Number(returned?.n || 0) > 0) {
          return json({ error: "Delete purchase return entries first." }, 409);
        }

        const rows = await env.DB.prepare(`
          SELECT product_id,SUM(quantity) AS quantity
          FROM purchase_items WHERE purchase_id=? GROUP BY product_id
        `).bind(id).all();

        for (const item of rows.results || []) {
          const product = await env.DB.prepare(
          "SELECT id,name,price,price_slabs FROM products WHERE id=?"
          ).bind(item.id).first();

          if (!product || Number(product.quantity) < Number(item.quantity)) {
            return json({
              error: "Cannot delete purchase: some purchased stock has already been sold or used."
            }, 409);
          }
        }

        const statements = [];
        for (const item of rows.results || []) {
          statements.push(env.DB.prepare(
            "UPDATE products SET quantity=quantity-? WHERE id=?"
          ).bind(Number(item.quantity), item.product_id));
        }

        statements.push(env.DB.prepare(
          "DELETE FROM supplier_payments WHERE purchase_id=?"
        ).bind(id));
        statements.push(env.DB.prepare(
          "DELETE FROM purchase_items WHERE purchase_id=?"
        ).bind(id));
        statements.push(env.DB.prepare(
          "DELETE FROM purchases WHERE id=?"
        ).bind(id));

        await env.DB.batch(statements);
        return json({ ok: true, message: "Purchase deleted; stock reversed." });
      }

      // SUPPLIER LEDGER
      if (path === "/api/supplier-ledger" && req.method === "GET") {
        const supplierId = url.searchParams.get("supplier_id");
        if (!supplierId) return json({ error: "Supplier ID required." }, 400);

        const supplier = await env.DB.prepare(
          "SELECT * FROM suppliers WHERE id=?"
        ).bind(supplierId).first();

        if (!supplier) return json({ error: "Supplier not found." }, 404);

        const [purchases, payments, returns] = await Promise.all([
          env.DB.prepare(
            "SELECT * FROM purchases WHERE supplier_id=? ORDER BY created_at DESC"
          ).bind(supplierId).all(),
          env.DB.prepare(
            "SELECT * FROM supplier_payments WHERE supplier_id=? ORDER BY created_at DESC"
          ).bind(supplierId).all(),
          env.DB.prepare(
            "SELECT * FROM purchase_returns WHERE supplier_id=? ORDER BY created_at DESC"
          ).bind(supplierId).all()
        ]);

        const purchaseRows = purchases.results || [];
        const paymentRows = payments.results || [];
        const returnRows = returns.results || [];

        const totalPurchases = purchaseRows.reduce((s,x) => s + Number(x.grand_total || 0), 0);
        const totalPayments = paymentRows.reduce((s,x) => s + Number(x.amount || 0), 0);
        const totalReturns = returnRows.reduce((s,x) => s + Number(x.total_amount || 0), 0);
        const balance = Number(supplier.opening_balance || 0) +
          totalPurchases - totalPayments - totalReturns;

        return json({
          supplier,
          purchases: purchaseRows,
          payments: paymentRows,
          returns: returnRows,
          totals: {
            purchases: totalPurchases,
            payments: totalPayments,
            returns: totalReturns,
            balance
          }
        });
      }

      // SUPPLIER PAYMENT
      if (path === "/api/supplier-payments" && req.method === "POST") {
        const p = await req.json();
        const amount = Number(p.amount);

        if (!requireText(p.supplier_id, 100) ||
            !Number.isFinite(amount) || amount <= 0) {
          return json({ error: "Valid supplier and payment amount required." }, 400);
        }

        const supplier = await env.DB.prepare(
          "SELECT id FROM suppliers WHERE id=?"
        ).bind(p.supplier_id).first();

        if (!supplier) return json({ error: "Supplier not found." }, 404);

        const id = crypto.randomUUID();
        const date = p.payment_date || new Date().toISOString().slice(0,10);
        const mode = String(p.payment_mode || "").slice(0,50);
        const notes = String(p.notes || "").slice(0,500);

        if (p.purchase_id) {
          const purchase = await env.DB.prepare(
            "SELECT id,balance_amount FROM purchases WHERE id=? AND supplier_id=?"
          ).bind(p.purchase_id, p.supplier_id).first();

          if (!purchase) return json({ error: "Purchase not found for supplier." }, 404);
          if (amount > Number(purchase.balance_amount || 0) + 0.000001) {
            return json({ error: "Payment exceeds outstanding balance." }, 400);
          }

          const result = await env.DB.batch([
            env.DB.prepare(`
              UPDATE purchases
              SET paid_amount=paid_amount+?,balance_amount=MAX(0,balance_amount-?)
              WHERE id=? AND supplier_id=? AND balance_amount>=?
            `).bind(amount, amount, p.purchase_id, p.supplier_id, amount),
            env.DB.prepare(`
              INSERT INTO supplier_payments
              (id,supplier_id,purchase_id,amount,payment_mode,payment_date,notes,created_at)
              SELECT ?,?,?,?,?,?,?,? WHERE changes()=1
            `).bind(
              id, p.supplier_id, p.purchase_id, amount,
              mode, date, notes, Date.now()
            )
          ]);

          if (result[1]?.meta?.changes !== 1) {
            return json({ error: "Purchase balance changed. Refresh and retry." }, 409);
          }
        } else {
          await env.DB.prepare(`
            INSERT INTO supplier_payments
            (id,supplier_id,purchase_id,amount,payment_mode,payment_date,notes,created_at)
            VALUES (?,?,?,?,?,?,?,?)
          `).bind(
            id, p.supplier_id, "", amount, mode, date, notes, Date.now()
          ).run();
        }

        return json({ ok: true, payment_id: id, message: "Supplier payment saved." });
      }

      // More routes continue in Part 4.

    
// PURCHASE RETURN: SAVE
      if (path === "/api/purchase-returns" && req.method === "POST") {
        const p = await req.json();

        if (!requireText(p.purchase_id, 100) ||
            !Array.isArray(p.items) || !p.items.length || p.items.length > 50) {
          return json({ error: "Purchase and return items are required." }, 400);
        }

        const purchase = await env.DB.prepare(
          "SELECT * FROM purchases WHERE id=?"
        ).bind(p.purchase_id).first();

        if (!purchase) return json({ error: "Purchase not found." }, 404);

        const quantities = new Map();
        for (const item of p.items) {
          const qty = Number(item.quantity);
          if (!requireText(item.product_id, 100) ||
              !Number.isInteger(qty) || qty < 1) {
            return json({ error: "Invalid return quantity." }, 400);
          }
          quantities.set(
            item.product_id,
            (quantities.get(item.product_id) || 0) + qty
          );
        }

        let total = 0;
        const returnItems = [];

        for (const [productId, qty] of quantities) {
          const purchased = await env.DB.prepare(`
            SELECT COALESCE(SUM(quantity),0) AS quantity,
                   COALESCE(SUM(purchase_rate*quantity),0) AS cost_total
            FROM purchase_items
            WHERE purchase_id=? AND product_id=?
          `).bind(p.purchase_id, productId).first();

          if (!purchased || qty > Number(purchased.quantity)) {
            return json({ error: "Return quantity exceeds purchased quantity." }, 400);
          }

          const previous = await env.DB.prepare(`
            SELECT COALESCE(SUM(ri.quantity),0) AS quantity
            FROM purchase_return_items ri
            JOIN purchase_returns r ON r.id=ri.return_id
            WHERE r.purchase_id=? AND ri.product_id=?
          `).bind(p.purchase_id, productId).first();

          if (qty + Number(previous?.quantity || 0) > Number(purchased.quantity)) {
            return json({ error: "Some quantity has already been returned." }, 400);
          }

          const product = await env.DB.prepare(
            "SELECT id,quantity FROM products WHERE id=?"
          ).bind(productId).first();

          if (!product || Number(product.quantity) < qty) {
            return json({
              error: "Available stock is lower than return quantity."
            }, 400);
          }

          const rate = Number(purchased.cost_total || 0) /
            Math.max(1, Number(purchased.quantity));
          const lineTotal = rate * qty;
          total += lineTotal;

          returnItems.push({
            id: crypto.randomUUID(),
            product_id: productId,
            quantity: qty,
            rate,
            line_total: lineTotal
          });
        }

        const returnId = crypto.randomUUID();
        const now = Date.now();
        const statements = [];

        for (const item of returnItems) {
          statements.push(env.DB.prepare(`
            UPDATE products SET quantity=quantity-?
            WHERE id=? AND quantity>=?
          `).bind(item.quantity, item.product_id, item.quantity));
        }

        statements.push(env.DB.prepare(`
          INSERT INTO purchase_returns
          (id,purchase_id,supplier_id,return_date,total_amount,notes,stock_restored,created_at)
          VALUES (?,?,?,?,?,?,1,?)
        `).bind(
          returnId,
          p.purchase_id,
          purchase.supplier_id,
          p.return_date || new Date().toISOString().slice(0,10),
          total,
          String(p.notes || "").slice(0,500),
          now
        ));

        for (const item of returnItems) {
          statements.push(env.DB.prepare(`
            INSERT INTO purchase_return_items
            (id,return_id,product_id,quantity,rate,line_total)
            VALUES (?,?,?,?,?,?)
          `).bind(
            item.id, returnId, item.product_id,
            item.quantity, item.rate, item.line_total
          ));
        }

        const results = await env.DB.batch(statements);
        for (let i = 0; i < returnItems.length; i++) {
          if (results[i]?.meta?.changes !== 1) {
            return json({
              error: "Stock changed during return. Refresh and try again."
            }, 409);
          }
        }

        return json({
          ok: true,
          return_id: returnId,
          total_amount: total,
          message: "Purchase return saved and stock reduced."
        });
      }

      // PURCHASE RETURN: DELETE AND RESTORE STOCK
      if (path === "/api/purchase-returns" && req.method === "DELETE") {
        const id = url.searchParams.get("id");
        if (!id) return json({ error: "Return ID required." }, 400);

        const ret = await env.DB.prepare(
          "SELECT * FROM purchase_returns WHERE id=?"
        ).bind(id).first();

        if (!ret) return json({ error: "Purchase return not found." }, 404);

        const { results = [] } = await env.DB.prepare(
          "SELECT * FROM purchase_return_items WHERE return_id=?"
        ).bind(id).all();

        const statements = [];
        for (const item of results) {
          statements.push(env.DB.prepare(
            "UPDATE products SET quantity=quantity+? WHERE id=?"
          ).bind(Number(item.quantity), item.product_id));
        }

        statements.push(env.DB.prepare(
          "DELETE FROM purchase_return_items WHERE return_id=?"
        ).bind(id));
        statements.push(env.DB.prepare(
          "DELETE FROM purchase_returns WHERE id=?"
        ).bind(id));

        await env.DB.batch(statements);
        return json({ ok: true, message: "Return deleted and stock restored." });
      }

      // DELETE SUPPLIER PAYMENT
      if (path === "/api/supplier-payments" && req.method === "DELETE") {
        const id = url.searchParams.get("id");
        if (!id) return json({ error: "Payment ID required." }, 400);

        const payment = await env.DB.prepare(
          "SELECT * FROM supplier_payments WHERE id=?"
        ).bind(id).first();

        if (!payment) return json({ error: "Payment not found." }, 404);

        const statements = [];
        if (payment.purchase_id) {
          statements.push(env.DB.prepare(`
            UPDATE purchases
            SET paid_amount=MAX(0,paid_amount-?),
                balance_amount=balance_amount+?
            WHERE id=?
          `).bind(
            Number(payment.amount),
            Number(payment.amount),
            payment.purchase_id
          ));
        }

        statements.push(env.DB.prepare(
          "DELETE FROM supplier_payments WHERE id=?"
        ).bind(id));

        await env.DB.batch(statements);
        return json({ ok: true, message: "Supplier payment deleted." });
      }

      // WEBSITE SETTINGS: SAVE
      if (path === "/api/settings" && req.method === "PUT") {
        const p = await req.json();
        const allowed = [
          "store_name", "whatsapp", "address",
          "opening_hours", "banner_image", "instagram", "google_map"
        ];

        for (const key of allowed) {
          if (p[key] !== undefined) {
            const value = String(p[key]).trim();
            if (value.length > 520000) {
              return json({ error: "Setting value is too large." }, 400);
            }

            await env.DB.prepare(`
              INSERT INTO website_settings (setting_key,setting_value)
              VALUES (?,?)
              ON CONFLICT(setting_key)
              DO UPDATE SET setting_value=excluded.setting_value
            `).bind(key, value).run();
          }
        }

        return json({ ok: true, message: "Settings saved." });
      }

      // DELETE ONLINE ORDER AND RESTORE STOCK
      if (path === "/api/orders" && req.method === "DELETE") {
        const id = url.searchParams.get("id");
        if (!id) return json({ error: "Order ID required." }, 400);

        const order = await env.DB.prepare(
          "SELECT * FROM orders WHERE id=?"
        ).bind(id).first();

        if (!order) return json({ error: "Order not found." }, 404);

        const statements = [];
        if (Number(order.stock_deducted) === 1 &&
            Number(order.stock_restored) === 0) {
          for (const item of JSON.parse(order.items_json || "[]")) {
            statements.push(env.DB.prepare(
              "UPDATE products SET quantity=quantity+? WHERE id=?"
            ).bind(Number(item.quantity) || 0, item.id));
          }
        }

        statements.push(env.DB.prepare(
          "DELETE FROM orders WHERE id=?"
        ).bind(id));

        await env.DB.batch(statements);
        return json({ ok: true, message: "Order deleted; stock restored where applicable." });
      }

      // RETAIL BILL HISTORY
      if (path === "/api/retail-bills" && req.method === "GET") {
  await ensureRetailBillPaymentColumns(env.DB);

  const { results = [] } = await env.DB.prepare(
    "SELECT * FROM retail_bills ORDER BY created_at DESC LIMIT 200"
  ).all();

  return json({
    bills: results.map(b => ({
      ...b,
      items: JSON.parse(b.items_json || "[]")
    }))
  });
}
      // RECEIVE PAYMENT FOR RETAIL BILL
if (path === "/api/retail-bills" && req.method === "PUT") {
  await ensureRetailBillPaymentColumns(env.DB);

  try {
    const p = await req.json();

    const billId = String(p.id || '');
    const amount = Number(p.amount_received);
    const paymentMode = String(p.payment_mode || 'Cash');

    if (!billId) {
      return json({ error: "Bill ID is required." }, 400);
    }

    if (!Number.isFinite(amount) || amount <= 0) {
      return json({ error: "Enter a valid payment amount." }, 400);
    }

    if (!["Cash", "UPI-Online", "UPI/Online", "Credit", "Partial"].includes(paymentMode)) {
      return json({ error: "Invalid payment mode." }, 400);
    }

    const bill = await env.DB.prepare(
      "SELECT * FROM retail_bills WHERE id=?"
    ).bind(billId).first();

    if (!bill) {
      return json({ error: "Retail bill not found." }, 404);
    }

    const total = Number(bill.subtotal) || 0;
    const oldPaid = Number(bill.paid_amount) || 0;
    const balance = Math.max(0, total - oldPaid);

    if (balance <= 0) {
      return json({ error: "This bill is already fully paid." }, 400);
    }

    if (amount > balance) {
      return json({
        error: `Payment cannot exceed remaining balance of ₹${balance}.`
      }, 400);
    }

    const result = await env.DB.prepare(`
      UPDATE retail_bills
      SET paid_amount = paid_amount + ?,
          balance_amount = MAX(0, subtotal - (paid_amount + ?)),
          payment_mode = ?,
          payment_recorded = 1
      WHERE id = ?
        AND MAX(0, subtotal - COALESCE(paid_amount, 0)) >= ?
    `).bind(
      amount,
      amount,
      paymentMode,
      billId,
      amount
    ).run();

    if (result.meta.changes !== 1) {
      return json({
        error: "Payment could not be recorded. Refresh and try again."
      }, 409);
    }

    const newPaid = oldPaid + amount;
    const newBalance = Math.max(0, total - newPaid);

    let loyaltyPointsEarned = 0;
    const customerPhone = String(bill.customer_phone || '').replace(/\D/g, '');

    if (newBalance === 0 && customerPhone) {
      try {
        const customerId = await getOrCreateCustomer(
          env,
          String(bill.customer_name || 'Walk-in Customer'),
          customerPhone
        );

        loyaltyPointsEarned = await awardLoyaltyPoints(
          env,
          customerId,
          total,
          'retail',
          billId
        );
      } catch (loyaltyError) {
        console.error('Retail payment loyalty error:', loyaltyError);
      }
    }

    return json({
      ok: true,
      message: "Payment received successfully.",
      paid_amount: newPaid,
      balance_amount: newBalance,
      loyalty_points_earned: loyaltyPointsEarned
    });

  } catch (e) {
    console.error("Retail payment error:", e);
    return json({
      error: e.message || "Payment could not be recorded."
    }, 500);
  }
}
      // CREATE RETAIL BILL
      if (path === "/api/retail-bills" && req.method === "POST") {
       await ensureRetailBillPaymentColumns(env.DB);

        try {
          const p = await req.json();
        const items = Array.isArray(p.items) ? p.items : [];

        if (!items.length || items.length > 50) {
          return json({ error: "No valid items in bill." }, 400);
        }

        const paymentMode = String(p.payment_mode || "Cash");
        let total = 0;
        let paid = Number(p.paid_amount ?? 0);
        const requestedPoints = Number(p.loyalty_points_redeemed || 0);
                
        if (!Number.isInteger(requestedPoints) || requestedPoints < 0) {
        return json({ error: "Invalid loyalty points." }, 400);
        }
        if (!["Cash", "UPI-Online", "UPI/Online", "Credit", "Partial"].includes(paymentMode)) {
          return json({ error: "Invalid payment mode." }, 400);
        }
        const isFullPayment = ["Cash", "UPI-Online", "UPI/Online"].includes(paymentMode);

if (!isFullPayment && requestedPoints > 0) {
  return json({ error: "Points can only be redeemed on full payment." }, 400);
}

        const quantities = new Map();
const cleanItems = [];

// Combine duplicate product quantities
for (const item of items) {
  const qty = Number(item.quantity);

  if (!requireText(item.id, 100) ||
      !Number.isInteger(qty) || qty < 1) {
    return json({ error: "Invalid bill item." }, 400);
  }

  quantities.set(
    item.id,
    (quantities.get(item.id) || 0) + qty
  );
}

// Calculate wholesale price on combined quantity
for (const [productId, qty] of quantities) {
  const product = await env.DB.prepare(
    "SELECT id,name,price,price_slabs FROM products WHERE id=?"
  ).bind(productId).first();

  if (!product) {
    return json({ error: "A product in this bill was not found." }, 400);
  }

  const normalPrice = Number(
    String(product.price).replace(/[₹,\s]/g, "")
  );

  if (!Number.isFinite(normalPrice) || normalPrice < 0) {
    return json({ error: "Invalid product price." }, 400);
  }

  let slabs = [];

  try {
    slabs = Array.isArray(product.price_slabs)
      ? product.price_slabs
      : JSON.parse(product.price_slabs || "[]");
  } catch (e) {
    return json({ error: "Invalid wholesale price configuration." }, 400);
  }

  if (!Array.isArray(slabs) || slabs.length > 20) {
    return json({ error: "Invalid wholesale price configuration." }, 400);
  }

  let slabPrice = normalPrice;
  let previousMinQty = 1;
  let previousSlabPrice = normalPrice;

  for (const slab of slabs) {
    const minQty = Number(slab.min_qty);
    const price = Number(slab.price);

    if (
      !Number.isInteger(minQty) ||
      minQty < 2 ||
      minQty <= previousMinQty ||
      !Number.isFinite(price) ||
      price < 0 ||
      price > previousSlabPrice
    ) {
      return json({
        error: "Invalid wholesale price configuration."
      }, 400);
    }

    previousMinQty = minQty;
    previousSlabPrice = price;

    if (qty >= minQty) {
      slabPrice = price;
    }
  }

  cleanItems.push({
    id: product.id,
    name: String(product.name || "").slice(0, 200),
    price: slabPrice,
    quantity: qty
  });
}

total = cleanItems.reduce(
  (sum, item) => sum + (Number(item.price) * Number(item.quantity)),
  0
);

if (!Number.isFinite(total) || total < 0) {
  return json({ error: "Invalid bill total." }, 400);
}
        if (isFullPayment) {
  paid = total;
}
  if (!Number.isFinite(paid) || paid < 0 || paid > total) {
  return json({ error: "Invalid bill amount." }, 400);
}

const customerPhone = String(p.customer_phone || "").replace(/\D/g, "");
let customerId = null;
let loyaltyDiscount = 0;

if (requestedPoints > 0) {
  if (customerPhone.length < 10) {
    return json({ error: "Customer mobile number is required for redemption." }, 400);
  }

  const customer = await env.DB.prepare(
    "SELECT id,points_balance FROM customers WHERE phone=?"
  ).bind(customerPhone).first();

  if (!customer) {
    return json({ error: "Customer has no loyalty points." }, 400);
  }

  customerId = customer.id;

  const availablePoints = Number(customer.points_balance || 0);
  const maxPoints = Math.min(
    availablePoints,
    Math.floor(total * 0.10)
  );

  if (requestedPoints > maxPoints) {
    return json({
      error: "Maximum redeemable points are " + maxPoints
    }, 400);
  }

  loyaltyDiscount = requestedPoints;
}
        const finalTotal = total - loyaltyDiscount;
        const finalPaid = isFullPayment ? finalTotal : paid;

if (
  !Number.isFinite(finalPaid) ||
  finalPaid < 0 ||
  finalPaid > finalTotal
) {
  return json({ error: "Invalid payment amount after discount." }, 400);
}
        
        const billId = crypto.randomUUID();
        const billNo = "BILL-" + Date.now();
        const deducted = [];

        try {
          for (const [productId, qty] of quantities) {
            const result = await env.DB.prepare(`
              UPDATE products SET quantity=quantity-?
              WHERE id=? AND quantity>=?
            `).bind(qty, productId, qty).run();

            if (result.meta.changes !== 1) {
              throw new Error("Stock changed or insufficient. Refresh and retry.");
            }
            deducted.push({ id: productId, quantity: qty });
          }
          
          await env.DB.prepare(`
  INSERT INTO retail_bills
  (
    id,bill_number,customer_name,customer_phone,items_json,subtotal,
    created_at,payment_mode,paid_amount,balance_amount,payment_recorded,
    loyalty_points_redeemed,loyalty_discount
  )
  VALUES (?,?,?,?,?,?,?,?,?,?,1,?,?)
`).bind(
  billId,
  billNo,
  String(p.customer_name || "Walk-in Customer").slice(0,150),
  String(p.customer_phone || "").slice(0,30),
  JSON.stringify(cleanItems),
  finalTotal,
  Date.now(),
  paymentMode,
  finalPaid,
  Math.max(0, finalTotal - finalPaid),
  requestedPoints,
  loyaltyDiscount
).run();
if (requestedPoints > 0) {
  await redeemLoyaltyPoints(
    env,
    customerId,
    requestedPoints,
    billId,
    "Admin"
  );
}
      
} catch (e) {
  // Remove incomplete bill if already inserted
  try {
    await env.DB.prepare(
      "DELETE FROM retail_bills WHERE id=?"
    ).bind(billId).run();
  } catch (deleteError) {
    console.error("Retail bill rollback error:", deleteError);
  }

  // Restore deducted stock
  for (const item of deducted) {
    try {
      await env.DB.prepare(
        "UPDATE products SET quantity=quantity+? WHERE id=?"
      ).bind(item.quantity, item.id).run();
    } catch (stockError) {
      console.error("Stock rollback error:", stockError);
    }
  }

  return json({
    error: e.message || "Bill could not be saved."
  }, 409);
}

let loyaltyPointsEarned = 0;

if (customerPhone.length >= 10) {
  try {
    customerId = customerId || await getOrCreateCustomer(
      env,
      String(p.customer_name || "Walk-in Customer"),
      customerPhone
    );

    if (finalPaid >= finalTotal && finalTotal > 0) {
      loyaltyPointsEarned = await awardLoyaltyPoints(
        env,
        customerId,
        total,
        "retail",
        billId
      );
    }
  } catch (loyaltyError) {
    console.error("Retail loyalty error:", loyaltyError);
  }
}

return json({
  ok: true,
  id: billId,
  bill_no: billNo,
  bill_number: billNo,
  customer_name: String(p.customer_name || "Walk-in Customer").slice(0,150),
  customer_phone: String(p.customer_phone || "").slice(0,30),
  items: cleanItems,
  total,
  subtotal: finalTotal,
  created_at: Date.now(),
  payment_mode: paymentMode,
  paid_amount: finalPaid,
  balance_amount: Math.max(0, finalTotal - finalPaid),
  loyalty_points_redeemed: requestedPoints,
  loyalty_discount: loyaltyDiscount,
  final_total: finalTotal,
  loyalty_points_earned: loyaltyPointsEarned
});
          } catch (e) {
      return json({
        error: "Server error. Please check Worker logs.",
        detail: String(e?.message || e).slice(0,300)
      }, 500);
    }
  }
};

  // PUBLIC CUSTOMER ORDER HANDLER
async function createCustomerOrder(req, env) {
  const deducted = [];

  try {
    const p = await req.json();

    if (!requireText(p.customer_name, 100) ||
        !requireText(p.phone, 25) ||
        !requireText(p.address, 300) ||
        !requireText(p.city, 100) ||
        !requireText(p.state, 100) ||
        !requireText(p.pincode, 15) ||
        !["bikaner", "other"].includes(p.delivery_location)) {
      return json({ error: "Please complete all required customer and address details." }, 400);
    }

    if (!Array.isArray(p.items) || !p.items.length || p.items.length > 50) {
      return json({ error: "Your cart is empty or invalid." }, 400);
    }

    const quantities = new Map();
    for (const item of p.items) {
      const qty = Number(item.quantity);
      if (!requireText(item.id, 100) ||
          !Number.isInteger(qty) || qty < 1 || qty > 100) {
        return json({ error: "Invalid product or quantity." }, 400);
      }
      quantities.set(item.id, (quantities.get(item.id) || 0) + qty);
    }

    const items = [];
    let subtotal = 0;

    for (const [id, qty] of quantities) {
      const product = await env.DB.prepare(
        "SELECT id,name,price,image,quantity,price_slabs FROM products WHERE id=?"
      ).bind(id).first();

      if (!product) return json({ error: "A product is no longer available." }, 400);

      const price = Number(String(product.price).replace(/[₹,\s]/g, ""));
      if (!Number.isFinite(price) || price < 0) {
        return json({ error: "Invalid product price." }, 400);
      }

      let slabPrice = price;
let slabs = [];

try {
  slabs = Array.isArray(product.price_slabs)
    ? product.price_slabs
    : JSON.parse(product.price_slabs || "[]");
} catch (e) {
  return json({ error: "Invalid wholesale price configuration." }, 400);
}

if (!Array.isArray(slabs) || slabs.length > 20) {
  return json({ error: "Invalid wholesale price configuration." }, 400);
}

let previousMinQty = 1;
let previousSlabPrice = price;

for (const slab of slabs) {
  const minQty = Number(slab.min_qty);
  const priceValue = Number(slab.price);

  if (
    !Number.isInteger(minQty) ||
    minQty < 2 ||
    minQty <= previousMinQty ||
    !Number.isFinite(priceValue) ||
    priceValue < 0 ||
    priceValue > previousSlabPrice
  ) {
    return json({ error: "Invalid wholesale price configuration." }, 400);
  }

  previousMinQty = minQty;
  previousSlabPrice = priceValue;

  if (qty >= minQty) {
    slabPrice = priceValue;
  }
}
      
subtotal += slabPrice * qty;

items.push({
  id: product.id,
  name: product.name,
  price: slabPrice,
  quantity: qty,
  image: product.image
});
    }

    const minimum = p.delivery_location === "bikaner" ? 500 : 1000;
    if (subtotal < minimum) {
      return json({
        error: `Minimum order amount is ₹${minimum}. Your cart total is ₹${subtotal}.`
      }, 400);
    }

    for (const item of items) {
      const result = await env.DB.prepare(`
        UPDATE products SET quantity=quantity-?
        WHERE id=? AND quantity>=?
      `).bind(item.quantity, item.id, item.quantity).run();

      if (result.meta.changes !== 1) {
        throw new Error("Stock changed. Please refresh your cart.");
      }
      deducted.push(item);
    }

    const orderId = crypto.randomUUID();
    await env.DB.prepare(`
      INSERT INTO orders (
        id,customer_name,phone,email,address,area,city,state,
        pincode,landmark,delivery_location,subtotal,items_json,
        status,created_at,stock_deducted,stock_restored
      ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    `).bind(
      orderId,
      p.customer_name.trim(),
      p.phone.trim(),
      String(p.email || "").trim(),
      p.address.trim(),
      String(p.area || "").trim(),
      p.city.trim(),
      p.state.trim(),
      p.pincode.trim(),
      String(p.landmark || "").trim(),
      p.delivery_location,
      subtotal,
      JSON.stringify(items),
      "Pending",
      Date.now(),
      1,
      0
    ).run();

    return json({
      ok: true,
      order_id: orderId,
      subtotal,
      message: "Your order has been submitted successfully."
    });

  } catch (e) {
    for (const item of deducted) {
      try {
        await env.DB.prepare(
          "UPDATE products SET quantity=quantity+? WHERE id=?"
        ).bind(item.quantity, item.id).run();
      } catch {}
    }

    return json({
      error: e.message || "Could not submit order. Please try again."
    }, 500);
  }
}
