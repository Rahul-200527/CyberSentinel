const {createHash}=require('node:crypto');
const {readSnapshot}=require('./server-snapshot');
const SEVERITIES=['low','medium','high','critical'];
const STATUSES=['open','investigating','resolved'];
// null = unknown; false = observed recovery; true = threshold crossed.
function evaluateAlerts(db,snapshot,ownerEmail,now=Date.now()) {
  const rules=[];
  const add=(user,key,active,severity,message)=>rules.push({user,key,active,severity,message});
  const fresh=(value,age)=>value && Number.isFinite(Date.parse(value.replace(' ','T')+'Z')) && now-Date.parse(value.replace(' ','T')+'Z')<=age && now-Date.parse(value.replace(' ','T')+'Z')>=-120000;
  const websites=db.prepare(`SELECT w.id,w.user_id,w.name,w.url,m.status AS uptime,m.checked_at AS uptime_at,s.status AS ssl,s.checked_at AS ssl_at,s.valid_to,s.days_remaining,h.status AS header_status,h.score,h.checked_at AS header_at FROM websites w LEFT JOIN monitoring_checks m ON m.id=(SELECT id FROM monitoring_checks WHERE website_id=w.id ORDER BY checked_at DESC,id DESC LIMIT 1) LEFT JOIN ssl_checks s ON s.website_id=w.id LEFT JOIN security_checks h ON h.website_id=w.id`).all();
  for(const w of websites){
    const key='website:'+w.id+':'+createHash('sha256').update(w.url).digest('hex').slice(0,16)+':';
    add(w.user_id,key+'offline',fresh(w.uptime_at,2*3600000)?w.uptime==='offline':null,'high',`${w.name}: latest availability check failed.`);
    const sslKnown=fresh(w.ssl_at,2*86400000);
    const expiry=Date.parse(w.valid_to||'');
    const expired=Number.isFinite(expiry)&&expiry<=now;
    const sslBad=['expired','invalid','unavailable','critical','expiring'].includes(w.ssl)||expired;
    add(w.user_id,key+'ssl',sslKnown?sslBad:null,expired||['expired','invalid','critical'].includes(w.ssl)?'critical':w.ssl==='unavailable'?'high':'medium',`${w.name}: TLS certificate requires review (${expired?'expired':w.ssl}).`);
    add(w.user_id,key+'headers',fresh(w.header_at,2*86400000)&&w.header_status==='checked'?w.score<80:null,w.score<40?'high':'medium',`${w.name}: security header score ${w.score}/100.`);
  }
  const owner=typeof ownerEmail==='string'&&ownerEmail.trim()?db.prepare('SELECT id FROM users WHERE email=? COLLATE NOCASE').get(ownerEmail.trim()):null;
  if(owner&&snapshot?.status==='available'&&!snapshot.stale){
    const m=snapshot.metrics,c=snapshot.counts,s=snapshot.sources;
    const host=(key,active,severity,message)=>add(owner.id,'host:'+key,active,severity,message);
    host('cpu',m.cpu_percent===null?null:m.cpu_percent>=90,'high','Host CPU sample is at least 90%.');
    host('memory',m.memory_used_bytes/m.memory_total_bytes>=.85,'high','Host memory utilization is at least 85%.');
    host('disk',m.disk_used_bytes/m.disk_total_bytes>=.85,'high','Host root disk utilization is at least 85%.');
    const sampled=(source,count,limit)=>source==='unavailable'?null:count>=limit?true:source==='partial'?null:false;
    host('ssh-invalid',sampled(s.ssh,c.ssh_invalid_user,20),'medium',`SSH sample contains ${c.ssh_invalid_user} invalid-user events (threshold 20). Review possible probing.`);
    host('ssh-failed',sampled(s.ssh,c.ssh_failed,10),'high',`SSH sample contains ${c.ssh_failed} failed authentication events (threshold 10).`);
    host('http-5xx',sampled(s.apache,c.http_5xx,10),'medium',`Apache sample contains ${c.http_5xx} HTTP 5xx responses (threshold 10).`);
  }
  db.exec('BEGIN');
  try{
    // Resolve alerts for removed websites; never resolve unknown or stale observations.
    const keys=new Set(websites.map(w=>`${w.user_id}:website:${w.id}:${createHash('sha256').update(w.url).digest('hex').slice(0,16)}`));
    for(const row of db.prepare("SELECT alert_id,user_id,rule_key FROM alert_context WHERE resolved_at IS NULL AND rule_key LIKE 'website:%'").all()){
      if(!keys.has(`${row.user_id}:${row.rule_key.split(':').slice(0,3).join(':')}`))db.prepare('UPDATE alert_context SET resolved_at=CURRENT_TIMESTAMP WHERE alert_id=?').run(row.alert_id);
    }
    let created=0;
    for(const r of rules){
      if(r.active===null)continue;
      const current=db.prepare('SELECT c.alert_id,a.severity FROM alert_context c JOIN alerts a ON a.id=c.alert_id WHERE c.user_id=? AND c.rule_key=? AND c.resolved_at IS NULL').get(r.user,r.key);
      if(!r.active){if(current)db.prepare('UPDATE alert_context SET resolved_at=CURRENT_TIMESTAMP WHERE alert_id=?').run(current.alert_id);continue;}
      if(current){
        db.prepare('UPDATE alert_context SET last_seen=CURRENT_TIMESTAMP WHERE alert_id=?').run(current.alert_id);
        db.prepare('UPDATE alerts SET message=?,severity=?,is_read=CASE WHEN ? THEN 0 ELSE is_read END WHERE id=?').run(r.message,r.severity,SEVERITIES.indexOf(r.severity)>SEVERITIES.indexOf(current.severity)?1:0,current.alert_id);
      }else{
        const id=db.prepare('INSERT INTO alerts(user_id,severity,message) VALUES (?,?,?)').run(r.user,r.severity,r.message).lastInsertRowid;
        db.prepare('INSERT INTO alert_context(alert_id,user_id,rule_key) VALUES (?,?,?)').run(id,r.user,r.key);created++;
      }
    }
    // Retain resolved, unlinked automatic alerts for 30 days. Keep linked incident evidence.
    db.exec(`DELETE FROM alerts WHERE id IN (SELECT c.alert_id FROM alert_context c WHERE c.resolved_at < datetime('now','-30 days') AND NOT EXISTS (SELECT 1 FROM incident_alert_links l WHERE l.alert_id=c.alert_id))`);
    db.exec('COMMIT');return created;
  }catch(error){db.exec('ROLLBACK');throw error;}
}
async function scanAlerts(db,options){return evaluateAlerts(db,await readSnapshot(options.filename),options.ownerEmail);}
function getOperations(db,userId){
 const alerts=db.prepare(`SELECT a.id,a.severity,a.message,a.is_read,a.created_at,c.last_seen,c.resolved_at,l.incident_id FROM alerts a LEFT JOIN alert_context c ON c.alert_id=a.id LEFT JOIN incident_alert_links l ON l.alert_id=a.id WHERE a.user_id=? ORDER BY (c.resolved_at IS NULL) DESC,a.id DESC LIMIT 100`).all(userId);
 const incidents=db.prepare(`SELECT i.id,i.title,i.severity,i.status,i.created_at,l.alert_id FROM incidents i LEFT JOIN incident_alert_links l ON l.incident_id=i.id WHERE i.user_id=? ORDER BY (i.status!='resolved') DESC,i.id DESC LIMIT 100`).all(userId);
 const active=db.prepare('SELECT COUNT(*) n FROM alerts a LEFT JOIN alert_context c ON c.alert_id=a.id WHERE a.user_id=? AND c.resolved_at IS NULL').get(userId).n;
 const critical=db.prepare("SELECT COUNT(*) n FROM incidents WHERE user_id=? AND severity='critical' AND status!='resolved'").get(userId).n;
 return {alerts,incidents,active_alerts:active,critical_incidents:critical};
}
function createIncident(db,userId,{title,severity,alertId=null}){
 if(alertId!==null){
   const a=db.prepare('SELECT id,message,severity FROM alerts WHERE id=? AND user_id=?').get(alertId,userId);
   if(!a)return {error:'Alert not found',code:404};
   if(db.prepare('SELECT incident_id FROM incident_alert_links WHERE alert_id=?').get(alertId))return {error:'Incident already exists for this alert',code:409};
   title=a.message.slice(0,200);severity=a.severity;
 }
 if(typeof title!=='string'||!title.trim()||title.trim().length>200||!SEVERITIES.includes(severity))return {error:'Invalid incident title or severity',code:400};
 db.exec('BEGIN');try{
 const id=db.prepare('INSERT INTO incidents(user_id,title,severity) VALUES (?,?,?)').run(userId,title.trim(),severity).lastInsertRowid;
 if(alertId!==null)db.prepare('INSERT INTO incident_alert_links(incident_id,alert_id) VALUES (?,?)').run(id,alertId);
 db.exec('COMMIT');return {id:Number(id)};
 }catch(error){db.exec('ROLLBACK');throw error;}
}
module.exports={evaluateAlerts,scanAlerts,getOperations,createIncident,STATUSES};
