
const COOKIE = "asd_admin";
const enc = new TextEncoder();

function json(data, status=200, headers={}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {"content-type":"application/json; charset=utf-8", ...headers}
  });
}

function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret),
    {name:"HMAC",hash:"SHA-256"}, false, ["sign"]
  );
  return b64(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}

async function valid(req, env) {
  const cookie = req.headers.get("Cookie") || "";
  const token = cookie.split(";").map(x=>x.trim())
    .find(x=>x.startsWith(COOKIE+"="))?.slice(COOKIE.length+1);

  if (!token || !env.ADMIN_PASSWORD) return false;

  const [payload, sig] = token.split(".");
  if (!payload || !sig) return false;

  const expected = await sign(payload, env.ADMIN_PASSWORD);
  if (sig !== expected) return false;

  try {
    const data = JSON.parse(atob(payload.replace(/-/g,"+").replace(/_/g,"/")));
    return data.exp > Date.now();
  } catch {
    return false;
  }
}

function requireText(value, max=300) {
  return typeof value === "string" && value.trim().length > 0
    && value.trim().length <= max;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(req);
    }

    if (!env.DB) {
      return json({error:"D1 database is not configured"},500);
    }
// PUBLIC: Get website settings
if (url.pathname==="/api/settings" && req.method==="GET") {
  const {results=[]} = await env.DB.prepare(
    "SELECT setting_key, setting_value FROM website_settings"
  ).all();

  const settings = {};
  for (const row of results) {
    settings[row.setting_key] = row.setting_value;
  }

  return json({settings});
}
    // PUBLIC: Get products
    if (url.pathname==="/api/products" && req.method==="GET") {
      const {results=[]} = await env.DB.prepare(
        "SELECT id,name,price,image,category,created_at FROM products ORDER BY created_at DESC"
      ).all();
      return json({products:results});
    }

    // PUBLIC: Submit customer order
    if (url.pathname==="/api/orders" && req.method==="POST") {
      try {
        const p = await req.json();

        if (!requireText(p.customer_name,100) ||
            !requireText(p.phone,25) ||
            !requireText(p.address,300) ||
            !requireText(p.city,100) ||
            !requireText(p.state,100) ||
            !requireText(p.pincode,15) ||
            !requireText(p.delivery_location,20)) {
          return json({error:"Please complete all required customer and address details."},400);
        }

        if (!["bikaner","other"].includes(p.delivery_location)) {
          return json({error:"Invalid delivery location."},400);
        }

        if (!Array.isArray(p.items) || p.items.length===0 || p.items.length>50) {
          return json({error:"Your cart is empty or invalid."},400);
        }

        // Verify product prices from the database
        const items = [];
        let subtotal = 0;

        for (const item of p.items) {
          if (!requireText(item.id,100)) {
            return json({error:"Invalid product."},400);
          }

          const product = await env.DB.prepare(
            "SELECT id,name,price,image FROM products WHERE id=?"
          ).bind(item.id).first();

          if (!product) {
            return json({error:"A product in your cart is no longer available."},400);
          }

          const price = Number(String(product.price).replace(/[₹,\s]/g,""));
          const quantity = Number(item.quantity);

          if (!Number.isFinite(price) || price<0 ||
    !Number.isInteger(quantity) || quantity<1 || quantity>100) {
  return json({error:"Invalid product price or quantity."},400);
}

if (product.quantity < quantity) {
  return json({
    error:`Only ${product.quantity} units of ${product.name} are available.`
  },400);
}

          subtotal += price * quantity;

          items.push({
            id:product.id,
            name:product.name,
            price,
            quantity,
            image:product.image
          });
        }

        const minimum = p.delivery_location==="bikaner" ? 500 : 1000;

        if (subtotal < minimum) {
          return json({
            error:`Minimum order amount is ₹${minimum}. Your cart total is ₹${subtotal}.`
          },400);
        }

        const id = crypto.randomUUID();
const deductedItems = [];

try {
  // Reduce product stock
  for (const item of items) {
    const result = await env.DB.prepare(
      "UPDATE products SET quantity=quantity-? WHERE id=? AND quantity>=?"
    ).bind(item.quantity,item.id,item.quantity).run();

    if (result.meta.changes !== 1) {
      for (const done of deductedItems) {
        await env.DB.prepare(
          "UPDATE products SET quantity=quantity+? WHERE id=?"
        ).bind(done.quantity,done.id).run();
      }

      return json({
        error:"Some products are out of stock. Please refresh your cart."
      },400);
    }

    deductedItems.push(item);
  }

  // Save customer order
  await env.DB.prepare(`
    INSERT INTO orders (
      id,customer_name,phone,email,address,area,city,state,
      pincode,landmark,delivery_location,subtotal,items_json,
      status,created_at,stock_deducted
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
  `).bind(
    id,
    p.customer_name.trim(),
    p.phone.trim(),
    (p.email||"").trim(),
    p.address.trim(),
    (p.area||"").trim(),
    p.city.trim(),
    p.state.trim(),
    p.pincode.trim(),
    (p.landmark||"").trim(),
    p.delivery_location,
    subtotal,
    JSON.stringify(items),
    "Pending",
    Date.now(),
    1
  ).run();

} catch(e) {
  // Restore stock if order could not be saved
  for (const item of deductedItems) {
    await env.DB.prepare(
      "UPDATE products SET quantity=quantity+? WHERE id=?"
    ).bind(item.quantity,item.id).run();
  }

  throw e;
}

        return json({
          ok:true,
          order_id:id,
          subtotal,
          message:"Your order has been submitted successfully."
        });

      } catch(e) {
        return json({error:"Could not submit order. Please try again."},500);
      }
    }

    // ADMIN LOGIN
    if (url.pathname==="/api/login" && req.method==="POST") {
      const body = await req.json();

      if (!env.ADMIN_PASSWORD || body.password !== env.ADMIN_PASSWORD)
        return json({error:"Incorrect password"},401);

      const payload = btoa(JSON.stringify({
        exp:Date.now()+7*24*60*60*1000
      })).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");

      const sig = await sign(payload,env.ADMIN_PASSWORD);

      return json({ok:true},200,{
        "set-cookie":`${COOKIE}=${payload}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
      });
    }

    if (url.pathname==="/api/logout" && req.method==="POST")
      return json({ok:true},200,{
        "set-cookie":`${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
      });

    if (url.pathname==="/api/me" && req.method==="GET")
      return await valid(req,env)
        ? json({ok:true})
        : json({error:"Login required"},401);
// ADMIN: Save website settings
if (url.pathname==="/api/settings" && req.method==="PUT") {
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
        return json({error:"Setting value is too large"},400);
      }

      await env.DB.prepare(
        "INSERT INTO website_settings (setting_key,setting_value) VALUES (?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value"
      ).bind(key,value).run();
    }
  }

  return json({ok:true,message:"Settings saved successfully"});
}
    // All remaining routes require Admin Login
    if (!await valid(req,env))
      return json({error:"Please login as Admin first"},401);

    // ADMIN: View orders
    if (url.pathname==="/api/orders" && req.method==="GET") {
      const {results=[]} = await env.DB.prepare(
        "SELECT * FROM orders ORDER BY created_at DESC"
      ).all();

      return json({
        orders:results.map(o=>({
          ...o,
          items:JSON.parse(o.items_json || "[]")
        }))
      });
    }

    // ADMIN: Add product
    if (url.pathname==="/api/products" && req.method==="POST") {
      const p = await req.json();

      if (!p.name || !p.image)
        return json({error:"Product name and photo are required"},400);

      if (p.image.length > 520000)
        return json({error:"Photo is too large"},413);

      const id = crypto.randomUUID();

      await env.DB.prepare(
        "INSERT INTO products (id,name,price,image,category,created_at) VALUES (?,?,?,?,?,?)"
      ).bind(id,p.name,p.price||"",p.image,p.category||"",Date.now()).run();

      return json({ok:true,id});
    }

    // ADMIN: Update product
    if (url.pathname==="/api/products" && req.method==="PUT") {
      const p = await req.json();

      if (!p.id || !p.name || !p.image)
        return json({error:"Product details are incomplete"},400);

      if (p.image.length > 520000)
        return json({error:"Photo is too large"},413);

      await env.DB.prepare(
        "UPDATE products SET name=?,price=?,image=?,category=? WHERE id=?"
      ).bind(p.name,p.price||"",p.image,p.category||"",p.id).run();

      return json({ok:true});
    }

    // ADMIN: Delete product
    if (url.pathname==="/api/products" && req.method==="DELETE") {
      await env.DB.prepare("DELETE FROM products WHERE id=?")
        .bind(url.searchParams.get("id")).run();
      return json({ok:true});
    }

    return json({error:"Not found"},404);
  }
};
