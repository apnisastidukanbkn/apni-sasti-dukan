APNI SASTI DUKAN - ADMIN PANEL PACKAGE

Is package mein:
- public/index.html : public shop website
- public/admin.html : product admin panel
- src/worker.js : API (Cloudflare Worker)
- schema.sql : D1 table schema
- wrangler.toml : deployment configuration

IMPORTANT:
1. ZIP ko extract karke repository ke andar files/folders upload karein. ZIP file ko as-is GitHub par upload na karein.
2. Cloudflare Worker project ko GitHub repository se connect karein.
3. wrangler.toml mein database_id ki jagah apne D1 database ka exact ID daalein.
4. Cloudflare Worker settings mein D1 binding banayein: Variable name DB, database apni-sasti-dukan-db.
5. Worker ke Secrets mein ADMIN_PASSWORD add karein. Strong, unique password use karein; ise kisi ke saath share na karein.
6. D1 Console mein schema.sql ka SQL ek baar execute karein (agar products table pehle se bani hai to IF NOT EXISTS ke karan safe hai).
7. Deploy ke baad /admin.html kholkar login karein. Website root URL par hogi.

NOTE:
- Product images D1 mein data URL ke roop mein store hoti hain. Upload image 3 MB se chhoti rakhein; API payload limit bhi hai.
- Ye starter setup hai. Public launch se pehle test karein.
- Admin password GitHub code mein kabhi na likhein.
