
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

async function valid(req, env) {
  const cookie = req.headers.get("Cookie") || "";
  const token = cookie.split(";")
    .map(x => x.trim())
    .find(x => x.startsWith(COOKIE + "="))
    ?.slice(COOKIE.length + 1);

  if (!token || !env.ADMIN_PASSWORD) return false;

  const [payload, sig] = token.split(".");
  if (!payload || !sig) return false;

  const expected = await sign(payload, env.ADMIN_PASSWORD);
  if (sig !== expected) return false;

  try {
    const data = JSON.parse(
      atob(payload.replace(/-/g, "+").replace(/_/g, "/"))
    );
    return data.exp > Date.now();
  } catch {
    return false;
  }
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
          return json({
            error: "Please complete all required customer and address details."
          }, 400);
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

          quantities.set(
            item.id,
            (quantities.get(item.id) || 0) + quantity
          );
        }

        const items = [];
        let subtotal = 0;

        for (const [productId, quantity] of quantities) {
          const product = await env.DB.prepare(
            "SELECT id,name,price,image,quantity FROM products WHERE id=?"
          ).bind(productId).first();

          if (!product) {
            return json({
              error: "A product in your cart is no longer available."
            }, 400);
          }

          const price = Number(
            String(product.price).replace(/[₹,\s]/g, "")
          );

          if (!Number.isFinite(price) || price < 0) {
            return json({ error: "Invalid product price." }, 400);
          }

          if (Number(product.quantity) < quantity) {
            return json({
              error: `Only ${product.quantity} units of ${product.name} are available.`
            }, 400);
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
          return json({
            error: `Minimum order amount is ₹${minimum}. Your cart total is ₹${subtotal}.`
          }, 400);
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

            return json({
              error: "Some products are out of stock. Please refresh your cart."
            }, 400);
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

    // ADMIN LOGIN
    if (url.pathname === "/api/login" && req.method === "POST") {
      const body = await req.json();

      if (!env.ADMIN_PASSWORD || body.password !== env.ADMIN_PASSWORD) {
        return json({ error: "Incorrect password" }, 401);
      }

      const payload = btoa(JSON.stringify({
        exp: Date.now() + 7 * 24 * 60 * 60 * 1000
      })).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

      const sig = await sign(payload, env.ADMIN_PASSWORD);

      return json({ ok: true }, 200, {
        "set-cookie": `${COOKIE}=${payload}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
      });
    }

    // ADMIN LOGOUT
    if (url.pathname === "/api/logout" && req.method === "POST") {
      return json({ ok: true }, 200, {
        "set-cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
      });
    }

    // CHECK ADMIN LOGIN
    if (url.pathname === "/api/me" && req.method === "GET") {
      return await valid(req, env)
        ? json({ ok: true })
        : json({ error: "Login required" }, 401);
    }

    // All remaining routes require Admin Login
    if (!await valid(req, env)) {
      return json({ error: "Please login as Admin first" }, 401);
    }

    // ADMIN: Save website settings
    if (url.pathname === "/api/settings" && req.method === "PUT") {
      const p = await req.json();

      const allowed = [
        "store_name",
        "whatsapp",
        "address",
        "opening_hours",
        "banner_image"
      ];

      for (const key of allowed) {
        if (p[key] !== undefined) {
          const value = String(p[key]).trim();

          if (value.length > 520000) {
            return json({ error: "Setting value is too large" }, 400);
          }

          await env.DB.prepare(
            `INSERT INTO website_settings (setting_key,setting_value)
             VALUES (?,?)
             ON CONFLICT(setting_key)
             DO UPDATE SET setting_value=excluded.setting_value`
          ).bind(key, value).run();
        }
      }

      return json({
        ok: true,
        message: "Settings saved successfully"
      });
    }

    // ADMIN: View orders
    if (url.pathname === "/api/orders" && req.method === "GET") {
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

    // ADMIN: Update order status / Cancel order
    if (url.pathname === "/api/orders" && req.method === "PUT") {
      const p = await req.json();

      if (!requireText(p.id, 100) || !requireText(p.status, 30)) {
        return json({ error: "Order ID and status are required." }, 400);
      }

      const allowedStatuses = [
        "Pending",
        "Confirmed",
        "Processing",
        "Shipped",
        "Delivered",
        "Cancelled"
      ];

      if (!allowedStatuses.includes(p.status)) {
        return json({ error: "Invalid order status." }, 400);
      }

      const order = await env.DB.prepare(
        "SELECT * FROM orders WHERE id=?"
      ).bind(p.id).first();

      if (!order) {
        return json({ error: "Order not found." }, 404);
      }

      if (order.status === "Cancelled" && p.status !== "Cancelled") {
        return json({
          error: "A cancelled order cannot be reopened."
        }, 400);
      }

      if (p.status === "Cancelled" && order.status !== "Cancelled") {
        const statements = [];

        if (Number(order.stock_deducted) === 1 &&
            Number(order.stock_restored) === 0) {
          const items = JSON.parse(order.items_json || "[]");

          for (const item of items) {
            statements.push(
              env.DB.prepare(
                "UPDATE products SET quantity=quantity+? WHERE id=?"
              ).bind(Number(item.quantity), item.id)
            );
          }

          statements.push(
            env.DB.prepare(
              "UPDATE orders SET status='Cancelled',stock_restored=1 WHERE id=?"
            ).bind(p.id)
          );
        } else {
          statements.push(
            env.DB.prepare(
              "UPDATE orders SET status='Cancelled' WHERE id=?"
            ).bind(p.id)
          );
        }

        await env.DB.batch(statements);

        return json({
          ok: true,
          message: "Order cancelled and stock restored."
        });
      }

      await env.DB.prepare(
        "UPDATE orders SET status=? WHERE id=?"
      ).bind(p.status, p.id).run();

      return json({
        ok: true,
        message: "Order status updated successfully."
      });
    }

    // ADMIN: RETAIL BILLING - CREATE BILL
    if (url.pathname === "/api/retail-bills" && req.method === "POST") {
      try {
        const p = await req.json();

        if (!Array.isArray(p.items) ||
            p.items.length === 0 ||
            p.items.length > 50) {
          return json({ error: "Please add products to the bill." }, 400);
        }

        const quantities = new Map();

        for (const item of p.items) {
          if (!requireText(item.id, 100)) {
            return json({ error: "Invalid product in bill." }, 400);
          }

          const quantity = Number(item.quantity);

          if (!Number.isInteger(quantity) || quantity < 1 || quantity > 1000) {
            return json({ error: "Invalid billing quantity." }, 400);
          }

          quantities.set(
            item.id,
            (quantities.get(item.id) || 0) + quantity
          );
        }

        const items = [];
        let subtotal = 0;

        // Read current product details and calculate total on server
        for (const [productId, quantity] of quantities) {
          const product = await env.DB.prepare(
            "SELECT id,name,price,image,quantity FROM products WHERE id=?"
          ).bind(productId).first();

          if (!product) {
            return json({ error: "A product in this bill was not found." }, 400);
          }

          const price = Number(
            String(product.price).replace(/[₹,\s]/g, "")
          );

          if (!Number.isFinite(price) || price < 0) {
            return json({
              error: `Invalid price for ${product.name}.`
            }, 400);
          }

          if (Number(product.quantity) < quantity) {
            return json({
              error: `Only ${product.quantity} units of ${product.name} are available.`
            }, 400);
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

        const billId = crypto.randomUUID();
        const createdAt = Date.now();
        const datePart = new Date(createdAt).toISOString()
          .slice(0, 10).replace(/-/g, "");
        const billNumber =
          `ASD-${datePart}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;

        const ids = [...quantities.keys()];
        const caseSql = ids.map(() => "WHEN ? THEN ?").join(" ");
        const idSql = ids.map(() => "?").join(",");
        const caseBindings = [];

        for (const [id, quantity] of quantities) {
          caseBindings.push(id, quantity);
        }

        // All products are deducted together, or none are deducted.
        const updateSql = `
          UPDATE products
          SET quantity = quantity - CASE id ${caseSql} ELSE 0 END
          WHERE id IN (${idSql})
          AND NOT EXISTS (
            SELECT 1 FROM products
            WHERE id IN (${idSql})
            AND quantity < CASE id ${caseSql} ELSE 0 END
          )
          AND (
            SELECT COUNT(*) FROM products WHERE id IN (${idSql})
          ) = ?
        `;

        const updateBindings = [
          ...caseBindings,
          ...ids,
          ...ids,
          ...caseBindings,
          ...ids,
          ids.length
        ];

        const updateStatement = env.DB.prepare(updateSql)
          .bind(...updateBindings);

        // Insert bill only when the stock update changed every product row.
        const insertStatement = env.DB.prepare(`
          INSERT INTO retail_bills
          (id,bill_number,customer_name,customer_phone,subtotal,items_json,created_at)
          SELECT ?,?,?,?,?,?,?
          WHERE changes() = ?
        `).bind(
          billId,
          billNumber,
          (p.customer_name || "Walk-in Customer").trim().slice(0, 100),
          (p.customer_phone || "").trim().slice(0, 25),
          subtotal,
          JSON.stringify(items),
          createdAt,
          ids.length
        );

        const results = await env.DB.batch([
          updateStatement,
          insertStatement
        ]);

        if (!results[1] || results[1].meta.changes !== 1) {
          return json({
            error: "Stock changed or is insufficient. Refresh products and try again."
          }, 400);
        }

        return json({
          ok: true,
          bill_id: billId,
          bill_number: billNumber,
          customer_name: (p.customer_name || "Walk-in Customer").trim(),
          customer_phone: (p.customer_phone || "").trim(),
          subtotal,
          items,
          created_at: createdAt,
          message: "Retail bill created successfully."
        });

      } catch (e) {
        return json({
          error: "Could not create retail bill. Please try again."
        }, 500);
      }
    }

    // ADMIN: VIEW RETAIL BILL HISTORY
    if (url.pathname === "/api/retail-bills" && req.method === "GET") {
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

    // ADMIN: Add product
    if (url.pathname === "/api/products" && req.method === "POST") {
      const p = await req.json();

      if (!requireText(p.name, 200) || !p.image) {
        return json({
          error: "Product name and photo are required"
        }, 400);
      }

      if (typeof p.image !== "string" || p.image.length > 520000) {
        return json({ error: "Photo is too large" }, 413);
      }

      const quantity = p.quantity === undefined ? 0 : Number(p.quantity);

      if (!validQuantity(quantity)) {
        return json({ error: "Enter a valid product quantity." }, 400);
      }

      const id = crypto.randomUUID();

      await env.DB.prepare(
        `INSERT INTO products
         (id,name,price,image,category,quantity,created_at)
         VALUES (?,?,?,?,?,?,?)`
      ).bind(
        id,
        p.name.trim(),
        p.price || "",
        p.image,
        p.category || "",
        quantity,
        Date.now()
      ).run();

      return json({ ok: true, id });
    }

    // ADMIN: Update product
    if (url.pathname === "/api/products" && req.method === "PUT") {
      const p = await req.json();

      if (!p.id || !requireText(p.name, 200) || !p.image) {
        return json({
          error: "Product details are incomplete"
        }, 400);
      }

      if (typeof p.image !== "string" || p.image.length > 520000) {
        return json({ error: "Photo is too large" }, 413);
      }

      const quantity = p.quantity === undefined ? 0 : Number(p.quantity);

      if (!validQuantity(quantity)) {
        return json({ error: "Enter a valid product quantity." }, 400);
      }

      await env.DB.prepare(
        `UPDATE products
         SET name=?,price=?,image=?,category=?,quantity=?
         WHERE id=?`
      ).bind(
        p.name.trim(),
        p.price || "",
        p.image,
        p.category || "",
        quantity,
        p.id
      ).run();

      return json({ ok: true });
    }

    // ADMIN: Delete product
    if (url.pathname === "/api/products" && req.method === "DELETE") {
      await env.DB.prepare(
        "DELETE FROM products WHERE id=?"
      ).bind(url.searchParams.get("id")).run();

      return json({ ok: true });
    }

    return json({ error: "Not found" }, 404);
  }
};
