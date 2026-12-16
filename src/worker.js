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
  return cookie.split(";").map(x => x.trim())
    .find(x => x.startsWith(COOKIE + "="))
    ?.slice(COOKIE.length + 1);
}

async function valid(req, env) {
  const token = readCookie(req);
  if (!token || !env.ADMIN_PASSWORD) return null;

  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;

  const expected = await sign(payload, env.ADMIN_PASSWORD);
  if (sig !== expected) return null;

  try {
    const data = JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/")));
    return data.exp > Date.now() ? data : null;
  } catch {
    return null;
  }
}

function sessionCookie(payload, sig) {
  return `${COOKIE}=${payload}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/`;
}

async function makeSession(user, env) {
  const payload = btoa(JSON.stringify({
    uid: user.id,
    username: user.username,
    role: user.role,
    exp: Date.now() + 60 * 60 * 1000
  }))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");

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
    iterations: 150000,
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

  return perms[module] === true ||
    perms[module]?.[action] === true ||
    perms["*"] === true;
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
  if (
    path === "/api/purchases" ||
    path === "/api/purchase-returns" ||
    path === "/api/supplier-payments" ||
    path === "/api/supplier-ledger"
  ) return ["purchases", action];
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
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(req);
    }

    if (!env.DB) {
      return json({ error: "D1 database is not configured" }, 500);
    }

    // PUBLIC: Get website settings
    if (url.pathname === "/api/settings" && req.method === "GET") {
      const { results = [] } = await env.DB.prepare(
        "SELECT setting_key, setting_value FROM website_settings"
      ).all();

      const settings = {};
      for (const row of results) {
        settings[row.setting_key] = row.setting_value;
      }
      return json({ settings });
    }

    // PUBLIC: Get products
    if (url.pathname === "/api/products" && req.method === "GET") {
      const { results = [] } = await env.DB.prepare(
        "SELECT id,name,price,image,category,quantity,created_at FROM products ORDER BY created_at DESC"
      ).all();

      return json({ products: results });
    }

    // PUBLIC: Submit customer order
    if (url.pathname === "/api/orders" && req.method === "POST") {
      const deductedItems = [];

      try {
        const p = await req.json();

        if (
          !requireText(p.customer_name, 100) ||
          !requireText(p.phone, 25) ||
          !requireText(p.address, 300) ||
          !requireText(p.city, 100) ||
          !requireText(p.state, 100) ||
          !requireText(p.pincode, 15) ||
          !requireText(p.delivery_location, 20)
        ) {
          return json({ error: "Please complete all required customer and address details." }, 400);
        }

        if (!["bikaner", "other"].includes(p.delivery_location)) {
          return json({ error: "Invalid delivery location." }, 400);
        }

        if (!Array.isArray(p.items) || p.items.length === 0 || p.items.length > 50) {
          return json({ error: "Your cart is empty or invalid." }, 400);
        }

        const quantities = new Map();

        for (const item of p.items) {
          if (!requireText(item.id, 100)) {
            return json({ error: "Invalid product." }, 400);
          }

          const quantity = Number(item.quantity);
          if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
            return json({ error: "Invalid product quantity." }, 400);
          }

          quantities.set(item.id, (quantities.get(item.id) || 0) + quantity);
        }

        const items = [];
        let subtotal = 0;

        for (const [productId, quantity] of quantities) {
          const product = await env.DB.prepare(
            "SELECT id,name,price,image,quantity FROM products WHERE id=?"
          ).bind(productId).first();

          if (!product) {
            return json({ error: "A product in your cart is no longer available." }, 400);
          }

          const price = Number(String(product.price).replace(/[₹,\\s]/g, ""));
          if (!Number.isFinite(price) || price < 0) {
            return json({ error: "Invalid product price." }, 400);
          }

          if (Number(product.quantity) < quantity) {
            return json({ error: `Only ${product.quantity} units of ${product.name} are available.` }, 400);
          }

          subtotal += price * quantity;
          items.push({
            id: product.id,
            name: product.name,
            price,
            quantity,
            image: product.image
          });
        }

        const minimum = p.delivery_location === "bikaner" ? 500 : 1000;
        if (subtotal < minimum) {
          return json({ error: `Minimum order amount is ₹${minimum}. Your cart total is ₹${subtotal}.` }, 400);
        }

        for (const item of items) {
          const result = await env.DB.prepare(
            "UPDATE products SET quantity=quantity-? WHERE id=? AND quantity>=?"
          ).bind(item.quantity, item.id, item.quantity).run();

          if (result.meta.changes !== 1) {
            for (const done of deductedItems) {
              await env.DB.prepare(
                "UPDATE products SET quantity=quantity+? WHERE id=?"
              ).bind(done.quantity, done.id).run();
            }
            return json({ error: "Some products are out of stock. Please refresh your cart." }, 400);
          }

          deductedItems.push(item);
        }

        const id = crypto.randomUUID();

        await env.DB.prepare(`
          INSERT INTO orders (
            id,customer_name,phone,email,address,area,city,state,
            pincode,landmark,delivery_location,subtotal,items_json,
            status,created_at,stock_deducted,stock_restored
          ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        `).bind(
          id,
          p.customer_name.trim(),
          p.phone.trim(),
          (p.email || "").trim(),
          p.address.trim(),
          (p.area || "").trim(),
          p.city.trim(),
          p.state.trim(),
          p.pincode.trim(),
          (p.landmark || "").trim(),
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
          order_id: id,
          subtotal,
          message: "Your order has been submitted successfully."
        });

      } catch (e) {
        for (const item of deductedItems) {
          try {
            await env.DB.prepare(
              "UPDATE products SET quantity=quantity+? WHERE id=?"
            ).bind(item.quantity, item.id).run();
          } catch {}
        }

        return json({
          error: "Could not submit order. Please try again."
        }, 500);
      }
    }

    // USER LOGIN
    if (url.pathname === "/api/login" && req.method === "POST") {
      const body = await req.json();
      await ensureUsersTable(env.DB);
      let user = null;
      const username = String(body.username || '').trim();

      if (!username && body.password === env.ADMIN_PASSWORD) {
        user = {id:'legacy-admin',username:'admin',role:'Admin',permissions:'{}',active:1};
      } else {
        user = await env.DB.prepare(
          "SELECT * FROM admin_users WHERE username=? AND active=1"
        ).bind(username).first();

        if (!user && username === (env.ADMIN_USERNAME || 'admin') && body.password === env.ADMIN_PASSWORD) {
          user = {id:crypto.randomUUID(),username,role:'Admin',permissions:'{}',active:1};
          const h=await hashPassword(body.password);
          await env.DB.prepare(
            "INSERT OR IGNORE INTO admin_users (id,username,password_hash,role,permissions,active,created_at) VALUES (?,?,?,?,?,1,?)"
          ).bind(user.id,username,h.salt+':'+h.hash,'Admin','{}',Date.now()).run();
        } else if (user && !(await passwordMatches(String(body.password||''),user.password_hash))) {
          user=null;
        }
      }

      if (!user || !user.active) return json({error:"Incorrect User ID or password"},401);
      return json({ok:true,user:{username:user.username,role:user.role}},200,{"set-cookie":await makeSession(user,env)});
    }

    if (url.pathname === "/api/logout" && req.method === "POST") {
      return json({ok:true},200,{"set-cookie":`${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`});
    }

    if (url.pathname === "/api/me" && req.method === "GET") {
      const session=await valid(req,env);
      return session ? json({ok:true,user:{username:session.username,role:session.role}}) : json({error:"Login required"},401);
    }

    if (url.pathname === "/api/session" && req.method === "POST") {
      const session=await valid(req,env);
      if(!session) return json({error:"Session expired"},401);
      return json({ok:true},200,{"set-cookie":await makeSession(session,env)});
    }

    const session = await valid(req, env);
    if (!session) return json({ error: "Please login first" }, 401);
    await ensureUsersTable(env.DB);

    let currentUser = session.uid==='legacy-admin'
      ? {id:'legacy-admin',username:'admin',role:'Admin',permissions:'{}',active:1}
      : await env.DB.prepare("SELECT * FROM admin_users WHERE id=? AND active=1").bind(session.uid).first();

    if (!currentUser) return json({error:"User account is disabled or deleted. Please login again."},401);

    if (url.pathname.startsWith('/api/users')) {
      if (currentUser.role !== 'Admin') return json({error:'Only Admin can manage users.'},403);

      if (url.pathname==='/api/users' && req.method==='GET') {
        const {results=[]}=await env.DB.prepare(
          "SELECT id,username,role,permissions,active,created_at FROM admin_users ORDER BY created_at DESC"
        ).all();
        return json({users:results.map(u=>({...u,permissions:JSON.parse(u.permissions||'{}')}))});
      }

      if (url.pathname==='/api/users' && req.method==='POST') {
        const p=await req.json();
        const username=String(p.username||'').trim();
        const password=String(p.password||'');
        const role=String(p.role||'Employee');
        const allowedRoles=['Manager','Employee','Other'];

        if(!requireText(username,60)||password.length<8||!allowedRoles.includes(role)) {
          return json({error:'Enter User ID, password (minimum 8 characters), and valid role.'},400);
        }

        const exists=await env.DB.prepare("SELECT id FROM admin_users WHERE username=?").bind(username).first();
        if(exists) return json({error:'This User ID already exists.'},409);

        const h=await hashPassword(password);
        const id=crypto.randomUUID();

        await env.DB.prepare(
          'INSERT INTO admin_users (id,username,password_hash,role,permissions,active,created_at) VALUES (?,?,?,?,?,1,?)'
        ).bind(id,username,h.salt+':'+h.hash,role,JSON.stringify(p.permissions||{}),Date.now()).run();

        return json({ok:true,id,message:'User created.'});
      }

      if (url.pathname==='/api/users' && req.method==='PUT') {
        const p=await req.json();
        if(!requireText(p.id,100)) return json({error:'User ID required.'},400);
        if(p.id==='legacy-admin') return json({error:'Bootstrap Admin is managed through Cloudflare secrets.'},400);

        const changes=[];
        const values=[];

        if(p.role!==undefined){
          if(!['Manager','Employee','Other'].includes(p.role)) return json({error:'Invalid role.'},400);
          changes.push('role=?'); values.push(p.role);
        }
        if(p.permissions!==undefined){
          changes.push('permissions=?'); values.push(JSON.stringify(p.permissions));
        }
        if(p.active!==undefined){
          changes.push('active=?'); values.push(p.active?1:0);
        }
        if(p.password){
          if(String(p.password).length<8) return json({error:'Password must be at least 8 characters.'},400);
          const h=await hashPassword(String(p.password));
          changes.push('password_hash=?'); values.push(h.salt+':'+h.hash);
        }

        if(!changes.length) return json({error:'No changes provided.'},400);

        values.push(p.id);
        await env.DB.prepare(`UPDATE admin_users SET ${changes.join(',')} WHERE id=?`).bind(...values).run();
        return json({ok:true});
      }

      return json({error:'Not found'},404);
    }

    const [moduleName,actionName]=permissionFor(url.pathname,req.method);
    if(!hasPermission(currentUser,moduleName,actionName)) {
      return json({error:`Permission denied: ${moduleName} ${actionName}`},403);
    }

    // DELETE ONLINE ORDER
    if (req.method === "DELETE" && url.pathname === "/api/orders") {
      const id = url.searchParams.get("id");
      if (!id) return json({ error: "Order ID required." }, 400);

      const order = await env.DB.prepare(
        "SELECT * FROM orders WHERE id=?"
      ).bind(id).first();

      if (!order) return json({ error: "Order not found." }, 404);

      const statements = [];

      if (Number(order.stock_deducted) === 1 && Number(order.stock_restored) === 0) {
        for (const item of JSON.parse(order.items_json || "[]")) {
          statements.push(env.DB.prepare(
            "UPDATE products SET quantity=quantity+? WHERE id=?"
          ).bind(Number(item.quantity)||0,item.id));
        }
      }

      statements.push(env.DB.prepare("DELETE FROM orders WHERE id=?").bind(id));
      await env.DB.batch(statements);

      return json({ ok:true, message:"Order deleted. Stock restored where applicable." });
    }

    // DELETE RETAIL BILL
    if (req.method === "DELETE" && url.pathname === "/api/retail-bills") {
      await ensureRetailBillPaymentColumns(env.DB);
      const id = url.searchParams.get("id");
      if (!id) return json({ error: "Bill ID required." }, 400);

      const bill = await env.DB.prepare(
        "SELECT * FROM retail_bills WHERE id=?"
      ).bind(id).first();

      if (!bill) return json({ error: "Retail bill not found." }, 404);

      const statements = [];
      for (const item of JSON.parse(bill.items_json || "[]")) {
        statements.push(env.DB.prepare(
          "UPDATE products SET quantity=quantity+? WHERE id=?"
        ).bind(Number(item.quantity)||0,item.id));
      }

      statements.push(env.DB.prepare("DELETE FROM retail_bills WHERE id=?").bind(id));
      await env.DB.batch(statements);

      return json({ ok:true, message:"Retail bill deleted and stock restored." });
    }

    // DELETE PURCHASE
    if (req.method === "DELETE" && url.pathname === "/api/purchases") {
      const id = url.searchParams.get("id");
      if (!id) return json({ error: "Purchase ID required." }, 400);

      const purchase = await env.DB.prepare(
        "SELECT * FROM purchases WHERE id=?"
      ).bind(id).first();

      if (!purchase) return json({ error: "Purchase not found." }, 404);

      const returned = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM purchase_returns WHERE purchase_id=?"
      ).bind(id).first();

      if (Number(returned?.n||0)>0) {
        return json({ error:"This purchase has return records. Delete its return entries first." },409);
      }

      const items = await env.DB.prepare(
        "SELECT product_id,SUM(quantity) AS quantity FROM purchase_items WHERE purchase_id=? GROUP BY product_id"
      ).bind(id).all();

      for (const item of (items.results||[])) {
        const product = await env.DB.prepare(
          "SELECT quantity FROM products WHERE id=?"
        ).bind(item.product_id).first();

        if (!product || Number(product.quantity)<Number(item.quantity)) {
          return json({ error:"Cannot delete this purchase because some purchased stock has already been sold or used. Adjust stock first." },409);
        }
      }

      const statements=[];
      for (const item of (items.results||[])) {
        statements.push(env.DB.prepare(
          "UPDATE products SET quantity=quantity-? WHERE id=?"
        ).bind(Number(item.quantity),item.product_id));
      }

      statements.push(env.DB.prepare("DELETE FROM supplier_payments WHERE purchase_id=?").bind(id));
      statements.push(env.DB.prepare("DELETE FROM purchase_items WHERE purchase_id=?").bind(id));
      statements.push(env.DB.prepare("DELETE FROM purchases WHERE id=?").bind(id));

      await env.DB.batch(statements);
      return json({ok:true,message:"Purchase deleted and purchased stock reversed."});
    }
    if (url.pathname === "/api/supplier-ledger" && req.method === "GET") {
          const supplierId = url.searchParams.get("supplier_id");
      if (!supplierId) return json({ error: "Supplier ID required." }, 400);

      const supplier = await env.DB.prepare(
        "SELECT * FROM suppliers WHERE id=?"
      ).bind(supplierId).first();

      if (!supplier) return json({ error: "Supplier not found." }, 404);

      const [purchases, payments, returns] = await Promise.all([
        env.DB.prepare("SELECT id,invoice_number,purchase_date,grand_total,paid_amount,balance_amount FROM purchases WHERE supplier_id=? ORDER BY created_at DESC").bind(supplierId).all(),
        env.DB.prepare("SELECT * FROM supplier_payments WHERE supplier_id=? ORDER BY created_at DESC").bind(supplierId).all(),
        env.DB.prepare("SELECT * FROM purchase_returns WHERE supplier_id=? ORDER BY created_at DESC").bind(supplierId).all()
      ]);

      const purchaseRows = purchases.results || [];
      const paymentRows = payments.results || [];
      const returnRows = returns.results || [];

      const totalPurchases = purchaseRows.reduce((s,x) => s + Number(x.grand_total || 0), 0);
      const totalPayments = paymentRows.reduce((s,x) => s + Number(x.amount || 0), 0);
      const totalReturns = returnRows.reduce((s,x) => s + Number(x.total_amount || 0), 0);
      const balance = Number(supplier.opening_balance || 0) + totalPurchases - totalPayments - totalReturns;

      return json({
        supplier,
        purchases: purchaseRows,
        payments: paymentRows,
        returns: returnRows,
        totals: { purchases: totalPurchases, payments: totalPayments, returns: totalReturns, balance }
      });
    }

    // RECORD SUPPLIER PAYMENT
    if (url.pathname === "/api/supplier-payments" && req.method === "POST") {
      const p = await req.json();
      const amount = Number(p.amount);

      if (!requireText(p.supplier_id, 100) || !Number.isFinite(amount) || amount <= 0) {
        return json({ error: "Valid supplier and payment amount required." }, 400);
      }

      const supplier = await env.DB.prepare("SELECT id FROM suppliers WHERE id=?").bind(p.supplier_id).first();
      if (!supplier) return json({ error: "Supplier not found." }, 404);

      const paymentId = crypto.randomUUID();
      const date = p.payment_date || new Date().toISOString().slice(0,10);
      const mode = String(p.payment_mode || "").slice(0,50);
      const notes = String(p.notes || "").slice(0,500);

      if (p.purchase_id) {
        const purchase = await env.DB.prepare(
          "SELECT id,balance_amount FROM purchases WHERE id=? AND supplier_id=?"
        ).bind(p.purchase_id, p.supplier_id).first();

        if (!purchase) return json({ error: "Purchase not found for this supplier." }, 404);
        if (amount > Number(purchase.balance_amount || 0) + 0.000001) {
          return json({ error: "Payment cannot exceed this purchase's outstanding balance." }, 400);
        }

        const results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE purchases
            SET paid_amount=paid_amount+?, balance_amount=MAX(0,balance_amount-?)
            WHERE id=? AND supplier_id=? AND balance_amount>=?
          `).bind(amount, amount, p.purchase_id, p.supplier_id, amount),

          env.DB.prepare(`
            INSERT INTO supplier_payments
            (id,supplier_id,purchase_id,amount,payment_mode,payment_date,notes,created_at)
            SELECT ?,?,?,?,?,?,?,? WHERE changes()=1
          `).bind(paymentId,p.supplier_id,p.purchase_id,amount,mode,date,notes,Date.now())
        ]);

        if (!results[1] || results[1].meta.changes !== 1) {
          return json({ error: "Purchase balance changed. Refresh ledger and try again." }, 409);
        }
      } else {
        await env.DB.prepare(`
          INSERT INTO supplier_payments
          (id,supplier_id,purchase_id,amount,payment_mode,payment_date,notes,created_at)
          VALUES (?,?,?,?,?,?,?,?)
        `).bind(paymentId,p.supplier_id,"",amount,mode,date,notes,Date.now()).run();
      }

      return json({ ok:true, payment_id:paymentId, message:"Supplier payment saved." });
    }

    // PURCHASE RETURN
    if (url.pathname === "/api/purchase-returns" && req.method === "POST") {
      try {
        const p = await req.json();

        if (!requireText(p.purchase_id,100) || !Array.isArray(p.items) || !p.items.length || p.items.length > 50) {
          return json({ error:"Purchase and return items are required." },400);
        }

        const purchase = await env.DB.prepare(
          "SELECT * FROM purchases WHERE id=?"
        ).bind(p.purchase_id).first();

        if (!purchase) return json({ error:"Purchase not found." },404);

        const quantities = new Map();

        for (const item of p.items) {
          const qty = Number(item.quantity);

          if (!requireText(item.product_id,100) || !Number.isInteger(qty) || qty < 1) {
            return json({ error:"Invalid return quantity." },400);
          }

          quantities.set(item.product_id,(quantities.get(item.product_id)||0)+qty);
        }

        let total = 0;
        const returnItems = [];

        for (const [productId,qty] of quantities) {
          const purchased = await env.DB.prepare(`
            SELECT COALESCE(SUM(quantity),0) AS quantity,
                   COALESCE(SUM(purchase_rate*quantity),0) AS cost_total
            FROM purchase_items WHERE purchase_id=? AND product_id=?
          `).bind(p.purchase_id,productId).first();

          if (!purchased || qty > Number(purchased.quantity)) {
            return json({ error:"Return quantity exceeds quantity purchased." },400);
          }

          const previous = await env.DB.prepare(`
            SELECT COALESCE(SUM(ri.quantity),0) AS quantity
            FROM purchase_return_items ri
            JOIN purchase_returns r ON r.id=ri.return_id
            WHERE r.purchase_id=? AND ri.product_id=?
          `).bind(p.purchase_id,productId).first();

          if (qty + Number(previous?.quantity || 0) > Number(purchased.quantity)) {
            return json({ error:"Some of this quantity has already been returned." },400);
          }

          const product = await env.DB.prepare(
            "SELECT id,quantity FROM products WHERE id=?"
          ).bind(productId).first();

          if (!product || Number(product.quantity) < qty) {
            return json({ error:"Available stock is lower than the return quantity. Sold units cannot be returned from available stock." },400);
          }

          const rate = Number(purchased.cost_total || 0) / Number(purchased.quantity);
          const lineTotal = rate * qty;
          total += lineTotal;

          returnItems.push({
            id:crypto.randomUUID(),
            product_id:productId,
            quantity:qty,
            rate,
            line_total:lineTotal
          });
        }

        const ids = [...quantities.keys()];
        const caseSql = ids.map(() => "WHEN ? THEN ?").join(" ");
        const idSql = ids.map(() => "?").join(",");
        const caseBindings = [];

        for (const [id,qty] of quantities) caseBindings.push(id,qty);

        const updateSql = `
          UPDATE products
          SET quantity=quantity-CASE id ${caseSql} ELSE 0 END
          WHERE id IN (${idSql})
          AND NOT EXISTS (
            SELECT 1 FROM products
            WHERE id IN (${idSql})
              AND quantity < CASE id ${caseSql} ELSE 0 END
          )
          AND (SELECT COUNT(*) FROM products WHERE id IN (${idSql}))=?
        `;

        const updateBindings = [...caseBindings,...ids,...ids,...caseBindings,...ids,ids.length];
        const returnId = crypto.randomUUID();
        const createdAt = Date.now();

        const statements = [
          env.DB.prepare(updateSql).bind(...updateBindings),

          env.DB.prepare(`
            INSERT INTO purchase_returns
            (id,purchase_id,supplier_id,return_date,total_amount,notes,stock_restored,created_at)
            SELECT ?,?,?,?,?,?,1,? WHERE changes()=?
          `).bind(returnId,p.purchase_id,purchase.supplier_id,p.return_date||new Date().toISOString().slice(0,10),total,String(p.notes||"").slice(0,500),createdAt,ids.length)
        ];

        for (const item of returnItems) {
          statements.push(env.DB.prepare(`
            INSERT INTO purchase_return_items
            (id,return_id,product_id,quantity,rate,line_total)
            SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM purchase_returns WHERE id=?)
          `).bind(item.id,returnId,item.product_id,item.quantity,item.rate,item.line_total,returnId));
        }

        const results = await env.DB.batch(statements);

        if (!results[1] || results[1].meta.changes !== 1) {
          return json({ error:"Stock changed or is insufficient. Refresh stock and try again." },409);
        }

        return json({
          ok:true,
          return_id:returnId,
          total_amount:total,
          message:"Purchase return saved and stock reduced."
        });

      } catch (e) {
        return json({ error:"Could not save purchase return. Please try again." },500);
      }
    }

    // SAVE WEBSITE SETTINGS
    if (url.pathname === "/api/settings" && req.method === "PUT") {
      const p = await req.json();

      const allowed = [
        "store_name",
        "whatsapp",
        "address",
        "opening_hours",
        "banner_image",
        "instagram",
        "google_map"
      ];

      for (const key of allowed) {
        if (p[key] !== undefined) {
          const value = String(p[key]).trim();

          if (value.length > 520000) {
            return json({ error: "Setting value is too large" }, 400);
          }

          await env.DB.prepare(`
            INSERT INTO website_settings (setting_key,setting_value)
            VALUES (?,?)
            ON CONFLICT(setting_key)
            DO UPDATE SET setting_value=excluded.setting_value
          `).bind(key, value).run();
        }
      }

      return json({ ok:true, message:"Settings saved successfully" });
    }

    // VIEW ORDERS
    if (url.pathname === "/api/orders" && req.method === "GET") {
      const { results = [] } = await env.DB.prepare(
        "SELECT * FROM orders ORDER BY created_at DESC"
      ).all();

      return json({ orders: results });
    }
    // ADD SUPPLIER
if (url.pathname === "/api/suppliers" && req.method === "POST") {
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
        id,
        p.name.trim(),
        String(p.phone || "").trim().slice(0,25),
        String(p.email || "").trim().slice(0,150),
        String(p.address || "").trim().slice(0,500),
        opening,
        Date.now()
      ).run();

      return json({ ok:true, id, message:"Supplier added successfully." });
    }

    if (url.pathname === "/api/suppliers" && req.method === "PUT") {
      const p = await req.json();
      if (!requireText(p.id,100) || !requireText(p.name,200)) {
        return json({error:"Supplier ID and name are required."},400);
      }

      const opening = Number(p.opening_balance || 0);
      if (!Number.isFinite(opening) || opening < 0) {
        return json({error:"Invalid opening balance."},400);
      }

      const result = await env.DB.prepare(
        "UPDATE suppliers SET name=?,phone=?,email=?,address=?,opening_balance=? WHERE id=?"
      ).bind(
        p.name.trim(),
        String(p.phone||'').trim(),
        String(p.email||'').trim(),
        String(p.address||'').trim(),
        opening,
        p.id
      ).run();

      if (!result.meta.changes) return json({error:"Supplier not found."},404);
      return json({ok:true,message:"Supplier updated."});
    }

    // PURCHASE HISTORY
    if (url.pathname === "/api/purchases" && req.method === "PUT") {
      const p = await req.json();

      if (!requireText(p.id,100) || !requireText(p.purchase_date,20)) {
        return json({error:"Purchase ID and date are required."},400);
      }

      if (p.supplier_id) {
        const sup = await env.DB.prepare(
          "SELECT id FROM suppliers WHERE id=?"
        ).bind(p.supplier_id).first();

        if (!sup) return json({error:"Supplier not found."},404);
      }

      const result = await env.DB.prepare(
        "UPDATE purchases SET supplier_id=?,invoice_number=?,purchase_date=?,notes=? WHERE id=?"
      ).bind(
        p.supplier_id||null,
        String(p.invoice_number||''),
        p.purchase_date,
        String(p.notes||''),
        p.id
      ).run();

      if (!result.meta.changes) return json({error:"Purchase not found."},404);
      return json({ok:true,message:"Purchase details updated. Stock and purchase items were not changed."});
    }

    // GET PURCHASE HISTORY
    if (url.pathname === "/api/purchases" && req.method === "GET") {
      const {results=[]} = await env.DB.prepare(`
        SELECT p.*, s.name AS supplier_name
        FROM purchases p
        LEFT JOIN suppliers s ON s.id=p.supplier_id
        ORDER BY p.created_at DESC
        LIMIT 200
      `).all();

      const {results:allItems=[]} = await env.DB.prepare(
        "SELECT * FROM purchase_items"
      ).all();

      const {results:allReturns=[]} = await env.DB.prepare(
        "SELECT * FROM purchase_returns ORDER BY created_at DESC"
      ).all();

      return json({
        purchases:results.map(p=>({
          ...p,
          items:allItems.filter(i=>i.purchase_id===p.id),
          returns:allReturns.filter(x=>x.purchase_id===p.id)
        }))
      });
    }

    // RETAIL BILL LIST
    if (url.pathname === "/api/retail-bills" && req.method === "GET") {
      await ensureRetailBillPaymentColumns(env.DB);

      const {results=[]} = await env.DB.prepare(
        "SELECT * FROM retail_bills ORDER BY created_at DESC LIMIT 200"
      ).all();

      return json({
        bills:results.map(b=>({
          ...b,
          items:JSON.parse(b.items_json||"[]")
        }))
      });
    }

    // ADD RETAIL BILL
    if (url.pathname === "/api/retail-bills" && req.method === "POST") {
      await ensureRetailBillPaymentColumns(env.DB);

      const p = await req.json();
      const items = Array.isArray(p.items) ? p.items : [];

      if (!items.length) return json({error:"No items in bill"},400);

      const paymentMode = String(p.payment_mode || "Cash");
      const subtotal = Number(p.total);
      const paidAmount = Number(p.paid_amount ?? subtotal);
      const balanceAmount = Math.max(0,subtotal-paidAmount);

      if (!Number.isFinite(subtotal) || subtotal < 0 ||
          !Number.isFinite(paidAmount) || paidAmount < 0 ||
          paidAmount > subtotal) {
        return json({error:"Invalid bill amount."},400);
      }

      if (!["Cash","UPI-Online","Credit","Partial"].includes(paymentMode)) {
        return json({error:"Invalid payment mode."},400);
      }

      const deductions = new Map();

      for (const item of items) {
        const qty = Number(item.quantity);
        if (!requireText(item.id,100) || !Number.isInteger(qty) || qty < 1) {
          return json({error:"Invalid bill item."},400);
        }
        deductions.set(item.id,(deductions.get(item.id)||0)+qty);
      }

      const billId = crypto.randomUUID();
      const billNo = "BILL-" + Date.now();
      const statements = [];

      for (const [productId,qty] of deductions) {
        statements.push(env.DB.prepare(
          "UPDATE products SET quantity=quantity-? WHERE id=? AND quantity>=?"
        ).bind(qty,productId,qty));
      }

      const insertedItems = items.map(item=>({
        id:item.id,
        name:item.name,
        price:Number(item.price)||0,
        quantity:Number(item.quantity)
      }));

      statements.push(env.DB.prepare(`
        INSERT INTO retail_bills
        (id,bill_number,customer_name,customer_phone,items_json,total,created_at,payment_mode,paid_amount,balance_amount,payment_recorded)
        VALUES (?,?,?,?,?,?,?,?,?,?,1)
      `).bind(
        billId,
        billNo,
        String(p.customer_name||"Walk-in Customer"),
        String(p.customer_phone||""),
        JSON.stringify(insertedItems),
        subtotal,
        Date.now(),
        paymentMode,
        paidAmount,
        balanceAmount
      ));

      const results = await env.DB.batch(statements);

      for (let i=0;i<deductions.size;i++) {
        if (results[i]?.meta?.changes !== 1) {
          return json({error:"Stock changed or insufficient. Refresh and retry."},409);
        }
      }

      return json({
        ok:true,
        id:billId,
        bill_no:billNo,
        total:subtotal,
        payment_mode:paymentMode,
        paid_amount:paidAmount,
        balance_amount:balanceAmount
      });
    }
    return json({ error: "Not found" }, 404);
  }
};
