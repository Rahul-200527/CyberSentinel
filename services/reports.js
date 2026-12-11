const {isServerOwner,readSnapshot}=require('./server-snapshot');
const DAY=86400000;
function reportDate(value){return new Date(value).toISOString().slice(0,10);}
function percentage(n,d){return d?Math.round(n/d*10000)/100:null;}
async function buildReport(db,userId,options={},now=Date.now()){
 const today=reportDate(now),start=reportDate(now-29*DAY),end=reportDate(now+DAY);
 const websites=db.prepare(`SELECT w.id,w.name,w.url,m.status AS latest_status,m.checked_at AS uptime_checked_at,s.status AS ssl_status,s.valid_to AS ssl_expires,s.checked_at AS ssl_checked_at,h.score AS header_score,h.grade AS header_grade,h.checked_at AS header_checked_at FROM websites w LEFT JOIN monitoring_checks m ON m.id=(SELECT id FROM monitoring_checks WHERE website_id=w.id ORDER BY checked_at DESC,id DESC LIMIT 1) LEFT JOIN ssl_checks s ON s.website_id=w.id LEFT JOIN security_checks h ON h.website_id=w.id WHERE w.user_id=? ORDER BY w.id`).all(userId);
 const history=db.prepare(`SELECT date(m.checked_at) AS day,COUNT(*) AS checks,SUM(m.status='online') AS online,SUM(m.status='offline') AS offline,AVG(CASE WHEN m.status='online' THEN m.response_ms END) AS response_ms FROM monitoring_checks m JOIN websites w ON w.id=m.website_id WHERE w.user_id=? AND m.checked_at>=? AND m.checked_at<? GROUP BY date(m.checked_at) ORDER BY day`).all(userId,start,end);
 const counts=db.prepare(`SELECT COUNT(*) AS checks,COALESCE(SUM(m.status='online'),0) AS online,COALESCE(SUM(m.status='offline'),0) AS offline,AVG(CASE WHEN m.status='online' THEN m.response_ms END) AS response_ms FROM monitoring_checks m JOIN websites w ON w.id=m.website_id WHERE w.user_id=? AND m.checked_at>=? AND m.checked_at<?`).get(userId,start,end);
 const daily=new Map(history.map(r=>[r.day,r]));
 const trend=Array.from({length:30},(_,i)=>{const day=reportDate(now-(29-i)*DAY);const r=daily.get(day)||{checks:0,online:0,offline:0,response_ms:null};return {day,checks:r.checks,online:r.online,offline:r.offline,uptime_percent:percentage(r.online,r.checks),average_response_ms:r.response_ms===null?null:Math.round(r.response_ms)};});
 const alerts=db.prepare(`SELECT COUNT(*) AS total,COALESCE(SUM(c.resolved_at IS NULL),0) AS active,COALESCE(SUM(a.is_read=0),0) AS unread FROM alerts a LEFT JOIN alert_context c ON c.alert_id=a.id WHERE a.user_id=?`).get(userId);
 const incidents=db.prepare(`SELECT COUNT(*) AS total,COALESCE(SUM(status='open'),0) AS open,COALESCE(SUM(status='investigating'),0) AS investigating,COALESCE(SUM(status='resolved'),0) AS resolved,COALESCE(SUM(severity='critical' AND status!='resolved'),0) AS critical_unresolved FROM incidents WHERE user_id=?`).get(userId);
 const scores=websites.map(w=>w.header_score).filter(Number.isFinite);
 const summary={websites:websites.length,online_websites:websites.filter(w=>w.latest_status==='online').length,checks:counts.checks,successful_checks:counts.online,failed_checks:counts.offline,uptime_percent:percentage(counts.online,counts.checks),average_response_ms:counts.response_ms===null?null:Math.round(counts.response_ms),average_header_score:scores.length?Math.round(scores.reduce((a,b)=>a+b,0)/scores.length):null,scored_websites:scores.length};
 // Never read host-wide telemetry on behalf of another account.
 let host=null;
 if(isServerOwner(db,userId,options.ownerEmail)){
   const snapshot=await readSnapshot(options.filename,now);
   if(snapshot.status==='available') {const {events,...rest}=snapshot;host=rest;} else host=snapshot;
 }
 return {generated_at:new Date(now).toISOString(),period:{start_utc:start,end_utc:today,days:30},summary,websites,trend,alerts,incidents,host};
}
// Quote every cell and neutralize spreadsheet formula prefixes in untrusted strings.
function csvCell(value){if(value===null||value===undefined)return '""';let s=String(value);if(typeof value==='string'&&(/^[\s\u0000-\u001f]*[=+\-@＝＋－＠]/u.test(s)||/^[\t\r\n]/.test(s)))s="'"+s;return '"'+s.replace(/"/g,'""')+'"';}
function toCSV(report){const rows=[['section','item','metric','value']];const add=(section,item,object)=>{for(const [key,value] of Object.entries(object))rows.push([section,item,key,value]);};add('report','period',report.period);add('report','metadata',{generated_at:report.generated_at});add('summary','all websites',report.summary);for(const w of report.websites)add('website',w.id,w);for(const day of report.trend)add('daily',day.day,day);add('alerts','all retained',report.alerts);add('incidents','all retained',report.incidents);if(report.host){const {metrics,sources,counts,...rest}=report.host;add('host','snapshot',rest);if(metrics)add('host','metrics',metrics);if(sources)add('host','log sources',sources);if(counts)add('host','sampled events',counts);}return rows.map(row=>row.map(csvCell).join(',')).join('\r\n')+'\r\n';}
module.exports={buildReport,toCSV,csvCell};
