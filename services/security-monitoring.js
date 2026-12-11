const {createSecurityMonitor}=require('./security');
const {MonitoringError}=require('./monitoring');
const {BlockedTarget}=require('./uptime');
function createSecurityMonitoringService(db,monitoring,check=createSecurityMonitor(process.env.MONITOR_ALLOWED_HOSTS||'')) {
    async function runCheck(id,{userId=null,cooldownSeconds=30}={}) {
        if (!Number.isSafeInteger(id)||id<=0||!Number.isSafeInteger(cooldownSeconds)||cooldownSeconds<0) throw new MonitoringError('Invalid monitoring parameters',400);
        const website=userId===null ? db.prepare('SELECT id,user_id,url FROM websites WHERE id=?').get(id) : db.prepare('SELECT id,user_id,url FROM websites WHERE id=? AND user_id=?').get(id,userId);
        if (!website) throw new MonitoringError('Website not found',404);
        if (monitoring.isBusy()) throw new MonitoringError('Monitoring is busy. Try again shortly.',429);
        if (db.prepare("SELECT website_id FROM security_checks WHERE website_id=? AND checked_at>=datetime('now',?)").get(id,`-${cooldownSeconds} seconds`)) throw new MonitoringError('Security analysis was performed recently.',429);
        return monitoring.runExclusive(id,async()=>{
            let result; try {result=await check(website.url);} catch(error) {if(error instanceof BlockedTarget) throw new MonitoringError(error.message,400);throw error;}
            const saved=db.prepare(`INSERT INTO security_checks (website_id,status,score,grade,checks_json,http_status,error_code,checked_at)
                SELECT id,?,?,?,?,?,?,CURRENT_TIMESTAMP FROM websites WHERE id=? AND user_id=? AND url=?
                ON CONFLICT(website_id) DO UPDATE SET status=excluded.status,score=excluded.score,grade=excluded.grade,checks_json=excluded.checks_json,http_status=excluded.http_status,error_code=excluded.error_code,checked_at=excluded.checked_at`)
                .run(result.status,result.score,result.grade,JSON.stringify(result.checks),result.http_status,result.error_code,id,website.user_id,website.url);
            if (!saved.changes) throw new MonitoringError('Website no longer exists',404);
            const {checks_json,...row}=db.prepare('SELECT * FROM security_checks WHERE website_id=?').get(id);
            return {...row,checks:JSON.parse(checks_json)};
        });
    }
    return {runCheck};
}
module.exports={createSecurityMonitoringService};
