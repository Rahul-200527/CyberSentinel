const test=require('node:test');
const assert=require('node:assert/strict');
const {once}=require('node:events');
const {randomBytes,createHash}=require('node:crypto');
const fs=require('node:fs/promises');
const os=require('node:os');
const path=require('node:path');
const {openDatabase}=require('../config/database');
const {createApp}=require('../server');
test('Server telemetry endpoint requires authentication and explicit owner',async t=>{
 const db=openDatabase(':memory:');const dir=await fs.mkdtemp(path.join(os.tmpdir(),'cs-host-api-'));
 const app=createApp(db,{origin:'http://localhost:3000',production:false,allowRegistration:false,serverOwnerEmail:'owner@example.com',serverSnapshotPath:path.join(dir,'snapshot.json')});
 const server=app.listen(0,'127.0.0.1');t.after(async()=>{await new Promise(r=>server.close(r));db.close();await fs.rm(dir,{recursive:true,force:true});});await once(server,'listening');
 const base=`http://127.0.0.1:${server.address().port}/api/server-monitoring`;
 function session(email){const id=db.prepare('INSERT INTO users(email,password_hash) VALUES (?,?)').run(email,'test').lastInsertRowid;const token=randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES (?,?,?)').run(createHash('sha256').update(token).digest('hex'),id,Date.now()+60000);return {Cookie:`cs_session=${token}`};}
 let res=await fetch(base);assert.equal(res.status,401);await res.text();
 res=await fetch(base,{headers:session('other@example.com')});assert.equal(res.status,403);await res.text();
 res=await fetch(base,{headers:session('owner@example.com')});assert.equal(res.status,200);assert.equal(res.headers.get('cache-control'),'no-store');assert.equal((await res.json()).status,'pending');
});
