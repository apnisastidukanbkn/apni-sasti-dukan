const COOKIE = "asd_admin";
const enc = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...headers
    }
  });
}

function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function unb64(value) {
  value = value.replace(/-/g, "+").replace(/_/g, "/");
  while (value.length % 4) value += "=";
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(value)));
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

async function makeToken(secret) {
  const payload = b64(enc.encode(JSON.stringify({
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })));
  return payload + "." + await sign(payload, secret);
}

async function validToken(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
const match = cookie.match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)"));
  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;

  const expected = await sign(parts[0], secret);
  if (expected !== parts[1]) return false;

  try {
    const payload = JSON.parse(new TextDecoder().decode(unb64(parts[0])));
    return payload.exp > Date.now();
  } catch {
    return false;
  }
}

function cookieHeader(value, maxAge = 604800) {
  return `${COOKIE}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

function noCache(headers = {}) {
  return {
    "cache-control": "no-store",
    ...headers
  };
}

function id() {
  return crypto.randomUUID();
}

function now() {
  return Date.now();
}

function number(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function safeString(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}

async function bodyJson(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

async function ensureColumn(db, table, column, definition) {
  const info = await db.prepare(`PRAGMA table_info(${table})`).all();
  const exists = (info.results || []).some(c => c.name === column);
  if (!exists) {
    await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`).run();
  }
}

async function ensureRetailPaymentColumns(db) {
  await ensureColumn(db, "retail_bills", "payment_mode", "TEXT DEFAULT 'Cash'");
  await ensureColumn(db, "retail_bills", "paid_amount", "REAL DEFAULT 0");
  await ensureColumn(db, "retail_bills", "balance_amount", "REAL DEFAULT 0");
}

async function ensureOrderStockColumns(db) {
  await ensureColumn(db, "orders", "stock_deducted", "INTEGER DEFAULT 0");
  await ensureColumn(db, "orders", "stock_restored", "INTEGER DEFAULT 0");
}

async function getProduct(db, productId) {
  return await db.prepare("SELECT * FROM products WHERE id = ?")
    .bind(productId).first();
}


async function updateStock(db, productId, change) {
  await db.prepare(
    "UPDATE products SET quantity = COALESCE(quantity, 0) + ? WHERE id = ?"
  ).bind(change, productId).run();
}

async function parseItems(itemsJson) {
  try {
    const parsed = JSON.parse(itemsJson || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function adminRequired(request, env) {
  return await validToken(request, env.ADMIN_PASSWORD);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
          "access-control-allow-headers": "Content-Type"
        }
      });
    }

    if (path === "/api/login" && request.method === "POST") {
      const data = await bodyJson(request);
      if (String(data.password || "") !== String(env.ADMIN_PASSWORD || "")) {
        return json({ error: "Incorrect password" }, 401, noCache());
      }

      const token = await makeToken(env.ADMIN_PASSWORD);
      return json({ ok: true }, 200, noCache({
        "set-cookie": cookieHeader(token)
      }));
    }

    if (path === "/api/logout" && request.method === "POST") {
      return json({ ok: true }, 200, noCache({
        "set-cookie": cookieHeader("", 0)
      }));
    }

    if (
  (path === "/api/auth" || path === "/api/me") &&
  request.method === "GET"
) {
  const authenticated = await adminRequired(request, env);

  return authenticated
    ? json({ ok: true, authenticated: true }, 200, noCache())
    : json({ error: "Login required" }, 401, noCache());
}

    if (path === "/api/health" && request.method === "GET") {
      return json({ ok: true, time: now() });
    }

    if (path === "/api/products" && request.method === "GET") {
      const products = await env.DB.prepare(
        "SELECT * FROM products ORDER BY created_at DESC"
      ).all();
      return json(products.results || []);
    }

    if (path === "/api/products" && request.method === "POST") {
      if (!await adminRequired(request, env)) return json({ error: "Unauthorized" }, 401);
      const p = await bodyJson(request);
      const productId = id();
      const name = safeString(p.name, 200);
      if (!name) return json({ error: "Product name is required" }, 400);

      await env.DB.prepare(`
        INSERT INTO products (id, name, price, image, category, stock, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).bind(
        productId,
        name,
        number(p.price),
        safeString(p.image, 1000),
        safeString(p.category, 100),
        number(p.stock),
        now()
      ).run();

      return json({ ok: true, id: productId });
    }

    if (path === "/api/products" && request.method === "PUT") {
      if (!await adminRequired(request, env)) return json({ error: "Unauthorized" }, 401);
      const p = await bodyJson(request);
      if (!p.id) return json({ error: "Product ID is required" }, 400);

      await env.DB.prepare(`
        UPDATE products
        SET name = ?, price = ?, image = ?, category = ?, stock = ?
        WHERE id = ?
      `).bind(
        safeString(p.name, 200),
        number(p.price),
        safeString(p.image, 1000),
        safeString(p.category, 100),
        number(p.stock),
        p.id
      ).run();

      return json({ ok: true });
    }

    if (path === "/api/products" && request.method === "DELETE") {
      if (!await adminRequired(request, env)) return json({ error: "Unauthorized" }, 401);
      const productId = url.searchParams.get("id");
      if (!productId) return json({ error: "Product ID is required" }, 400);
      await env.DB.prepare("DELETE FROM products WHERE id = ?").bind(productId).run();
      return json({ ok: true });
    }

    if (path === "/api/settings" && request.method === "GET") {
      const settings = await env.DB.prepare(
        "SELECT key, value FROM settings"
      ).all();
      const result = {};
      for (const item of settings.results || []) result[item.key] = item.value;
      return json(result);
    }

    if (path === "/api/settings" && request.method === "PUT") {
      if (!await adminRequired(request, env)) return json({ error: "Unauthorized" }, 401);
      const p = await bodyJson(request);
      const allowed = [
        "shop_name", "tagline", "phone", "address", "instagram",
        "google_map", "logo", "currency"
      ];

      for (const key of allowed) {
        if (p[key] !== undefined) {
          await env.DB.prepare(`
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
          `).bind(key, safeString(p[key], 2000)).run();
        }
      }

      return json({ ok: true });
    }

    if (!await adminRequired(request, env)) {
      return json({ error: "Unauthorized" }, 401);
    }
        if (path === "/api/orders" && request.method === "GET") {
      const orders = await env.DB.prepare(
        "SELECT * FROM orders ORDER BY created_at DESC"
      ).all();
      return json(orders.results || []);
    }

    if (path === "/api/orders" && request.method === "PUT") {
      const p = await bodyJson(request);
      if (!p.id) return json({ error: "Order ID is required" }, 400);

      const current = await env.DB.prepare(
        "SELECT * FROM orders WHERE id = ?"
      ).bind(p.id).first();

      if (!current) return json({ error: "Order not found" }, 404);

      if (p.status !== undefined) {
        await env.DB.prepare(
          "UPDATE orders SET status = ? WHERE id = ?"
        ).bind(safeString(p.status, 50), p.id).run();
      }

      return json({ ok: true });
    }

    if (request.method === "DELETE" && path === "/api/orders") {
      const orderId = url.searchParams.get("id");
      if (!orderId) return json({ error: "Order ID is required" }, 400);

      await ensureOrderStockColumns(env.DB);

      const order = await env.DB.prepare(
        "SELECT * FROM orders WHERE id = ?"
      ).bind(orderId).first();

      if (!order) return json({ error: "Order not found" }, 404);

      if (number(order.stock_deducted) === 1 && number(order.stock_restored) === 0) {
        const items = await parseItems(order.items_json);
        for (const item of items) {
          const productId = item.product_id || item.id;
          const quantity = number(item.quantity);
          if (productId && quantity > 0) {
            await updateStock(env.DB, productId, quantity);
          }
        }
      }

      await env.DB.prepare("DELETE FROM orders WHERE id = ?")
        .bind(orderId).run();

      return json({ ok: true });
    }

    if (path === "/api/retail-bills" && request.method === "GET") {
      await ensureRetailPaymentColumns(env.DB);
      const bills = await env.DB.prepare(
        "SELECT * FROM retail_bills ORDER BY created_at DESC"
      ).all();
      return json(bills.results || []);
    }

    if (path === "/api/retail-bills" && request.method === "DELETE") {
      const billId = url.searchParams.get("id");
      if (!billId) return json({ error: "Bill ID is required" }, 400);

      const bill = await env.DB.prepare(
        "SELECT * FROM retail_bills WHERE id = ?"
      ).bind(billId).first();

      if (!bill) return json({ error: "Bill not found" }, 404);

      const items = await parseItems(bill.items_json);
      for (const item of items) {
        const productId = item.product_id || item.id;
        const quantity = number(item.quantity);
        if (productId && quantity > 0) {
          await updateStock(env.DB, productId, quantity);
        }
      }

      await env.DB.prepare("DELETE FROM retail_bills WHERE id = ?")
        .bind(billId).run();

      return json({ ok: true });
    }

    if (path === "/api/retail-bills" && request.method === "POST") {
      await ensureRetailPaymentColumns(env.DB);

      const p = await bodyJson(request);
      const items = Array.isArray(p.items) ? p.items : [];

      if (!items.length) return json({ error: "No items in bill" }, 400);

      const paymentMode = String(p.payment_mode || "Cash");
      const subtotal = number(p.total);
      const paidAmount = number(p.paid_amount, subtotal);
      const balanceAmount = Math.max(0, subtotal - paidAmount);

      if (!["Cash", "UPI/Online", "Credit", "Partial"].includes(paymentMode)) {
        return json({ error: "Invalid payment method" }, 400);
      }

      if (
        subtotal <= 0 ||
        paidAmount < 0 ||
        paidAmount > subtotal ||
        ((paymentMode === "Cash" || paymentMode === "UPI/Online") && Math.abs(paidAmount - subtotal) > 0.009) ||
        (paymentMode === "Credit" && paidAmount !== 0) ||
        (paymentMode === "Partial" && (paidAmount <= 0 || paidAmount >= subtotal))
      ) {
        return json({ error: "Payment amount does not match payment method" }, 400);
      }

      const billId = id();
      const billNo = "RB-" + Date.now().toString().slice(-8);
      const createdAt = now();

      for (const item of items) {
        const productId = item.product_id || item.id;
        const quantity = number(item.quantity);
        if (!productId || quantity <= 0) {
          return json({ error: "Invalid bill item" }, 400);
        }

        const product = await getProduct(env.DB, productId);
        if (!product) return json({ error: "Product not found: " + productId }, 400);
        if (number(product.quantity) < quantity) {
          return json({ error: "Insufficient stock for " + product.name }, 400);
        }
      }

      const statements = [];

      for (const item of items) {
        const productId = item.product_id || item.id;
        const quantity = number(item.quantity);
        const product = await getProduct(env.DB, productId);
        const price = number(item.price, number(product.price));
        const lineTotal = price * quantity;

        statements.push(
          env.DB.prepare(
            "UPDATE products SET stock = COALESCE(stock, 0) - ? WHERE id = ?"
          ).bind(quantity, productId)
        );
      }

      statements.push(
        env.DB.prepare(`
          INSERT INTO retail_bills
          (id, bill_no, customer_name, customer_phone, items_json, total,
           payment_mode, paid_amount, balance_amount, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          billId,
          billNo,
          safeString(p.customer_name || "Walk-in Customer", 200),
          safeString(p.customer_phone, 30),
          JSON.stringify(items),
          subtotal,
          paymentMode,
          paidAmount,
          balanceAmount,
          createdAt
        )
      );

      await env.DB.batch(statements);

      return json({
        ok: true,
        id: billId,
        bill_no: billNo,
        total: subtotal,
        payment_mode: paymentMode,
        paid_amount: paidAmount,
        balance_amount: balanceAmount
      });
    }
        if (path === "/api/purchases" && request.method === "GET") {
      const purchases = await env.DB.prepare(
        "SELECT * FROM purchases ORDER BY created_at DESC"
      ).all();

      const allItems = await env.DB.prepare(
        "SELECT * FROM purchase_items ORDER BY rowid ASC"
      ).all();

      const allReturns = await env.DB.prepare(
        "SELECT * FROM purchase_returns ORDER BY created_at DESC"
      ).all();

      const result = (purchases.results || []).map(p => ({
        ...p,
        items: (allItems.results || []).filter(x => x.purchase_id === p.id),
        returns: (allReturns.results || []).filter(x => x.purchase_id === p.id)
      }));

      return json(result);
    }

    if (path === "/api/purchases" && request.method === "POST") {
      const p = await bodyJson(request);
      const items = Array.isArray(p.items) ? p.items : [];
      if (!items.length) return json({ error: "Add at least one product" }, 400);

      const purchaseId = id();
      const createdAt = now();
      const purchaseDate = safeString(p.purchase_date, 30) || new Date().toISOString().slice(0, 10);

      let subtotal = 0;
      let gstTotal = 0;
      let discountTotal = 0;

      for (const item of items) {
        const productId = item.product_id || item.id;
        const quantity = number(item.quantity);
        const rate = number(item.purchase_rate);
        if (!productId || quantity <= 0 || rate < 0) {
          return json({ error: "Invalid purchase item" }, 400);
        }
        const product = await getProduct(env.DB, productId);
        if (!product) return json({ error: "Product not found" }, 400);

        const gross = quantity * rate;
        const discount = number(item.discount);
        const gstRate = number(item.gst_rate);
        const taxable = Math.max(0, gross - discount);
        const gst = taxable * gstRate / 100;

        subtotal += gross;
        discountTotal += discount;
        gstTotal += gst;
      }

      const otherCost = number(p.other_cost);
      const grandTotal = Math.max(0, subtotal - discountTotal + gstTotal + otherCost);
      const paidAmount = Math.min(grandTotal, Math.max(0, number(p.paid_amount)));
      const balanceAmount = Math.max(0, grandTotal - paidAmount);

      const statements = [];

      statements.push(env.DB.prepare(`
        INSERT INTO purchases
        (id, supplier_id, invoice_number, purchase_date, invoice_file,
         subtotal, discount_total, gst_total, other_cost, grand_total,
         paid_amount, balance_amount, payment_mode, notes, status,
         stock_added, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'received', 1, ?)
      `).bind(
        purchaseId,
        p.supplier_id || null,
        safeString(p.invoice_number, 100),
        purchaseDate,
        safeString(p.invoice_file, 2000),
        subtotal,
        discountTotal,
        gstTotal,
        otherCost,
        grandTotal,
        paidAmount,
        balanceAmount,
        safeString(p.payment_mode, 50),
        safeString(p.notes, 1000),
        createdAt
      ));

      for (const item of items) {
        const productId = item.product_id || item.id;
        const quantity = number(item.quantity);
        const rate = number(item.purchase_rate);
        const product = await getProduct(env.DB, productId);
        const gross = quantity * rate;
        const discount = number(item.discount);
        const gstRate = number(item.gst_rate);
        const taxable = Math.max(0, gross - discount);
        const gst = taxable * gstRate / 100;
        const lineTotal = taxable + gst;

        statements.push(env.DB.prepare(`
          INSERT INTO purchase_items
          (id, purchase_id, product_id, product_name, quantity,
           purchase_rate, selling_price, discount, gst_rate, line_total)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          id(),
          purchaseId,
          productId,
          product.name,
          quantity,
          rate,
          number(item.selling_price),
          discount,
          gstRate,
          lineTotal
        ));

        statements.push(env.DB.prepare(
          "UPDATE products SET stock = COALESCE(stock, 0) + ?, price = ? WHERE id = ?"
        ).bind(quantity, number(item.selling_price, number(product.price)), productId));
      }

      if (p.supplier_id && paidAmount > 0) {
        statements.push(env.DB.prepare(`
          INSERT INTO supplier_payments
          (id, supplier_id, purchase_id, amount, payment_mode, payment_date, notes, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          id(),
          p.supplier_id,
          purchaseId,
          paidAmount,
          safeString(p.payment_mode, 50),
          purchaseDate,
          "Payment at purchase entry",
          createdAt
        ));
      }

      await env.DB.batch(statements);
      return json({ ok: true, id: purchaseId, grand_total: grandTotal });
    }

    if (path === "/api/purchases" && request.method === "DELETE") {
      const purchaseId = url.searchParams.get("id");
      if (!purchaseId) return json({ error: "Purchase ID is required" }, 400);

      const purchase = await env.DB.prepare(
        "SELECT * FROM purchases WHERE id = ?"
      ).bind(purchaseId).first();

      if (!purchase) return json({ error: "Purchase not found" }, 404);

      const returned = await env.DB.prepare(
        "SELECT COUNT(*) AS total FROM purchase_returns WHERE purchase_id = ?"
      ).bind(purchaseId).first();

      if (number(returned?.total) > 0) {
        return json({ error: "Delete purchase returns first" }, 409);
      }

      
if (path === "/api/purchases" && request.method === "DELETE") {
  const purchaseId = url.searchParams.get("id");
  if (!purchaseId) return json({ error: "Purchase ID is required" }, 400);

  const purchase = await env.DB.prepare(
    "SELECT * FROM purchases WHERE id = ?"
  ).bind(purchaseId).first();

  if (!purchase) return json({ error: "Purchase not found" }, 404);

  const returned = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM purchase_returns WHERE purchase_id = ?"
  ).bind(purchaseId).first();

  if (number(returned?.total) > 0) {
    return json({ error: "Delete purchase returns first" }, 409);
  }

  const items = await env.DB.prepare(
    "SELECT * FROM purchase_items WHERE purchase_id = ?"
  ).bind(purchaseId).all();

  for (const item of items.results || []) {
    const product = await getProduct(env.DB, item.product_id);
    if (!product || number(product.quantity) < number(item.quantity)) {
      return json({
        error: "Some purchased stock has already been sold or used. Adjust stock first."
      }, 409);
    }
  }

  const statements = [];

  for (const item of items.results || []) {
    statements.push(env.DB.prepare(
      "UPDATE products SET quantity = COALESCE(quantity, 0) - ? WHERE id = ?"
    ).bind(number(item.quantity), item.product_id));
  }

  statements.push(env.DB.prepare(
    "DELETE FROM supplier_payments WHERE purchase_id = ?"
  ).bind(purchaseId));

  statements.push(env.DB.prepare(
    "DELETE FROM purchase_items WHERE purchase_id = ?"
  ).bind(purchaseId));

  statements.push(env.DB.prepare(
    "DELETE FROM purchases WHERE id = ?"
  ).bind(purchaseId));

  await env.DB.batch(statements);
  return json({ ok: true });
}

    if (path === "/api/suppliers" && request.method === "GET") {
      const suppliers = await env.DB.prepare(
        "SELECT * FROM suppliers ORDER BY name ASC"
      ).all();
      return json(suppliers.results || []);
    }

    if (path === "/api/suppliers" && request.method === "POST") {
      const p = await bodyJson(request);
      const name = safeString(p.name, 200);
      if (!name) return json({ error: "Supplier name is required" }, 400);

      const supplierId = id();
      await env.DB.prepare(`
        INSERT INTO suppliers (id, name, phone, email, address, opening_balance, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).bind(
        supplierId,
        name,
        safeString(p.phone, 30),
        safeString(p.email, 200),
        safeString(p.address, 1000),
        number(p.opening_balance),
        now()
      ).run();

      return json({ ok: true, id: supplierId });
    }

    if (path === "/api/suppliers" && request.method === "DELETE") {
      const supplierId = url.searchParams.get("id");
      if (!supplierId) return json({ error: "Supplier ID is required" }, 400);

      await env.DB.prepare(
        "UPDATE purchases SET supplier_id = NULL WHERE supplier_id = ?"
      ).bind(supplierId).run();

      await env.DB.prepare(
        "DELETE FROM supplier_payments WHERE supplier_id = ?"
      ).bind(supplierId).run();

      await env.DB.prepare(
        "DELETE FROM suppliers WHERE id = ?"
      ).bind(supplierId).run();

      return json({ ok: true });
    }
        if (path === "/api/supplier-payments" && request.method === "GET") {
      const payments = await env.DB.prepare(
        "SELECT * FROM supplier_payments ORDER BY payment_date DESC, created_at DESC"
      ).all();
      return json(payments.results || []);
    }

    if (path === "/api/supplier-payments" && request.method === "POST") {
      const p = await bodyJson(request);
      if (!p.supplier_id) return json({ error: "Supplier is required" }, 400);

      const amount = number(p.amount);
      if (amount <= 0) return json({ error: "Enter a valid payment amount" }, 400);

      const paymentId = id();
      const paymentDate = safeString(p.payment_date, 30) || new Date().toISOString().slice(0, 10);

      await env.DB.prepare(`
        INSERT INTO supplier_payments
        (id, supplier_id, purchase_id, amount, payment_mode, payment_date, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        paymentId,
        p.supplier_id,
        p.purchase_id || "",
        amount,
        safeString(p.payment_mode, 50),
        paymentDate,
        safeString(p.notes, 1000),
        now()
      ).run();

      if (p.purchase_id) {
        await env.DB.prepare(`
          UPDATE purchases
          SET paid_amount = COALESCE(paid_amount, 0) + ?,
              balance_amount = MAX(0, COALESCE(balance_amount, 0) - ?)
          WHERE id = ?
        `).bind(amount, amount, p.purchase_id).run();
      }

      return json({ ok: true, id: paymentId });
    }

    if (path === "/api/supplier-payments" && request.method === "DELETE") {
      const paymentId = url.searchParams.get("id");
      if (!paymentId) return json({ error: "Payment ID is required" }, 400);

      const payment = await env.DB.prepare(
        "SELECT * FROM supplier_payments WHERE id = ?"
      ).bind(paymentId).first();

      if (!payment) return json({ error: "Payment not found" }, 404);

      if (payment.purchase_id) {
        await env.DB.prepare(`
          UPDATE purchases
          SET paid_amount = MAX(0, COALESCE(paid_amount, 0) - ?),
              balance_amount = COALESCE(balance_amount, 0) + ?
          WHERE id = ?
        `).bind(payment.amount, payment.amount, payment.purchase_id).run();
      }

      await env.DB.prepare(
        "DELETE FROM supplier_payments WHERE id = ?"
      ).bind(paymentId).run();

      return json({ ok: true });
    }

    if (path === "/api/supplier-ledger" && request.method === "GET") {
      const supplierId = url.searchParams.get("supplier_id");
      if (!supplierId) return json({ error: "Supplier ID is required" }, 400);

      const supplier = await env.DB.prepare(
        "SELECT * FROM suppliers WHERE id = ?"
      ).bind(supplierId).first();

      if (!supplier) return json({ error: "Supplier not found" }, 404);

      const purchases = await env.DB.prepare(
        "SELECT * FROM purchases WHERE supplier_id = ? ORDER BY purchase_date DESC"
      ).bind(supplierId).all();

      const payments = await env.DB.prepare(
        "SELECT * FROM supplier_payments WHERE supplier_id = ? ORDER BY payment_date DESC"
      ).bind(supplierId).all();

      const returns = await env.DB.prepare(
        "SELECT * FROM purchase_returns WHERE supplier_id = ? ORDER BY return_date DESC"
      ).bind(supplierId).all();

      const purchaseTotal = (purchases.results || []).reduce((sum, p) => sum + number(p.grand_total), 0);
      const paymentTotal = (payments.results || []).reduce((sum, p) => sum + number(p.amount), 0);
      const returnTotal = (returns.results || []).reduce((sum, p) => sum + number(p.total_amount), 0);

      return json({
        supplier,
        purchases: purchases.results || [],
        payments: payments.results || [],
        returns: returns.results || [],
        balance: number(supplier.opening_balance) + purchaseTotal - paymentTotal - returnTotal
      });
    }

    if (path === "/api/purchase-returns" && request.method === "POST") {
      const p = await bodyJson(request);
      const purchaseId = p.purchase_id;
      const items = Array.isArray(p.items) ? p.items : [];

      if (!purchaseId || !items.length) {
        return json({ error: "Purchase and return items are required" }, 400);
      }

      const purchase = await env.DB.prepare(
        "SELECT * FROM purchases WHERE id = ?"
      ).bind(purchaseId).first();

      if (!purchase) return json({ error: "Purchase not found" }, 404);

      const returnId = id();
      const returnDate = safeString(p.return_date, 30) || new Date().toISOString().slice(0, 10);
      let totalAmount = 0;
      const statements = [];

      for (const item of items) {
        const productId = item.product_id;
        const quantity = number(item.quantity);
        const rate = number(item.rate);

        if (!productId || quantity <= 0) {
          return json({ error: "Invalid return item" }, 400);
        }

        const product = await getProduct(env.DB, productId);
        if (!product || number(product.stock) < quantity) {
          return json({ error: "Insufficient stock to return this product" }, 400);
        }

        const lineTotal = quantity * rate;
        totalAmount += lineTotal;

        statements.push(env.DB.prepare(
          "UPDATE products SET stock = COALESCE(stock, 0) - ? WHERE id = ?"
        ).bind(quantity, productId));

        statements.push(env.DB.prepare(`
          INSERT INTO purchase_return_items
          (id, return_id, product_id, quantity, rate, line_total)
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(id(), returnId, productId, quantity, rate, lineTotal));
      }

      statements.push(env.DB.prepare(`
        INSERT INTO purchase_returns
        (id, purchase_id, supplier_id, return_date, total_amount, notes, stock_restored, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 0, ?)
      `).bind(
        returnId,
        purchaseId,
        purchase.supplier_id,
        returnDate,
        totalAmount,
        safeString(p.notes, 1000),
        now()
      ));

      await env.DB.batch(statements);
      return json({ ok: true, id: returnId, total_amount: totalAmount });
    }

    if (path === "/api/purchase-returns" && request.method === "DELETE") {
      const returnId = url.searchParams.get("id");
      if (!returnId) return json({ error: "Return ID is required" }, 400);

      const items = await env.DB.prepare(
        "SELECT * FROM purchase_return_items WHERE return_id = ?"
      ).bind(returnId).all();

      const statements = [];
      for (const item of items.results || []) {
        statements.push(env.DB.prepare(
          "UPDATE products SET stock = COALESCE(stock, 0) + ? WHERE id = ?"
        ).bind(number(item.quantity), item.product_id));
      }

      statements.push(env.DB.prepare(
        "DELETE FROM purchase_return_items WHERE return_id = ?"
      ).bind(returnId));

      statements.push(env.DB.prepare(
        "DELETE FROM purchase_returns WHERE id = ?"
      ).bind(returnId));

      await env.DB.batch(statements);
      return json({ ok: true });
    }

    if (path === "/api/retail-bills" && request.method === "GET") {
      await ensureRetailPaymentColumns(env.DB);
      const bills = await env.DB.prepare(
        "SELECT * FROM retail_bills ORDER BY created_at DESC"
      ).all();
      return json(bills.results || []);
    }

    if (path === "/api/retail-bills" && request.method === "POST") {
      await ensureRetailPaymentColumns(env.DB);
      const p = await bodyJson(request);
      const items = Array.isArray(p.items) ? p.items : [];

      if (!items.length) return json({ error: "No items in bill" }, 400);

      const paymentMode = String(p.payment_mode || "Cash");
      const subtotal = number(p.total);
      const paidAmount = number(p.paid_amount, subtotal);
      const balanceAmount = Math.max(0, subtotal - paidAmount);

      if (!["Cash", "UPI/Online", "Credit", "Partial"].includes(paymentMode)) {
        return json({ error: "Invalid payment method" }, 400);
      }

      if (
        subtotal <= 0 ||
        paidAmount < 0 ||
        paidAmount > subtotal ||
        ((paymentMode === "Cash" || paymentMode === "UPI/Online") && Math.abs(paidAmount - subtotal) > 0.009) ||
        (paymentMode === "Credit" && paidAmount !== 0) ||
        (paymentMode === "Partial" && (paidAmount <= 0 || paidAmount >= subtotal))
      ) {
        return json({ error: "Payment amount does not match payment method" }, 400);
      }

      const billId = id();
      const billNo = "RB-" + Date.now().toString().slice(-8);
      const createdAt = now();

      for (const item of items) {
        const productId = item.product_id || item.id;
        const quantity = number(item.quantity);
        if (!productId || quantity <= 0) {
          return json({ error: "Invalid bill item" }, 400);
        }

        const product = await getProduct(env.DB, productId);
        if (!product) return json({ error: "Product not found: " + productId }, 400);
        if (number(product.stock) < quantity) {
          return json({ error: "Insufficient stock for " + product.name }, 400);
        }
      }

      const statements = [];

      for (const item of items) {
        const productId = item.product_id || item.id;
        const quantity = number(item.quantity);
        statements.push(
          env.DB.prepare(
            "UPDATE products SET stock = COALESCE(stock, 0) - ? WHERE id = ?"
          ).bind(quantity, productId)
        );
      }

      statements.push(
        env.DB.prepare(`
          INSERT INTO retail_bills
          (id, bill_no, customer_name, customer_phone, items_json, total,
           payment_mode, paid_amount, balance_amount, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          billId,
          billNo,
          safeString(p.customer_name || "Walk-in Customer", 200),
          safeString(p.customer_phone, 30),
          JSON.stringify(items),
          subtotal,
          paymentMode,
          paidAmount,
          balanceAmount,
          createdAt
        )
      );

      await env.DB.batch(statements);

      return json({
        ok: true,
        id: billId,
        bill_no: billNo,
        total: subtotal,
        payment_mode: paymentMode,
        paid_amount: paidAmount,
        balance_amount: balanceAmount
      });
    }

    return json({ error: "Not found" }, 404);
  }
};
