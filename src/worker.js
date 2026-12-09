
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

async function requireAdmin(req, env) {
  return await valid(req, env);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    if (!env.DB) return json({error:"D1 binding DB configured नहीं है"},500);

    if (url.pathname==="/api/products" && req.method==="GET") {
      const {results=[]} = await env.DB.prepare(
        "SELECT id,name,price,image,category,created_at FROM products ORDER BY created_at DESC"
      ).all();
      return json({products:results});
    }

    if (url.pathname==="/api/login" && req.method==="POST") {
      const body = await req.json();

      if (!env.ADMIN_PASSWORD || body.password !== env.ADMIN_PASSWORD)
        return json({error:"गलत password"},401);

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

    if (!await requireAdmin(req,env))
      return json({error:"पहले Admin login करें"},401);

    if (url.pathname==="/api/products" && req.method==="POST") {
      const p = await req.json();

      if (!p.name || !p.image)
        return json({error:"नाम और फोटो जरूरी हैं"},400);

      if (p.image.length > 520000)
        return json({error:"Photo बहुत बड़ी है; छोटी image इस्तेमाल करें"},413);

      const id = crypto.randomUUID();

      await env.DB.prepare(
        "INSERT INTO products (id,name,price,image,category,created_at) VALUES (?,?,?,?,?,?)"
      ).bind(id,p.name,p.price||"",p.image,p.category||"",Date.now()).run();

      return json({ok:true,id});
    }

    if (url.pathname==="/api/products" && req.method==="PUT") {
      const p = await req.json();

      if (!p.id || !p.name || !p.image)
        return json({error:"Product details अधूरी हैं"},400);

      if (p.image.length > 520000)
        return json({error:"Photo बहुत बड़ी है"},413);

      await env.DB.prepare(
        "UPDATE products SET name=?,price=?,image=?,category=? WHERE id=?"
      ).bind(p.name,p.price||"",p.image,p.category||"",p.id).run();

      return json({ok:true});
    }

    if (url.pathname==="/api/products" && req.method==="DELETE") {
      await env.DB.prepare("DELETE FROM products WHERE id=?")
        .bind(url.searchParams.get("id")).run();
      return json({ok:true});
    }

    return json({error:"Not found"},404);
  }
};
