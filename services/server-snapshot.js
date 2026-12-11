const fs = require('node:fs/promises');
const MAX_BYTES = 65536;
const TYPES = ['ssh_failed','ssh_invalid_user','ssh_accepted','http_4xx','http_5xx'];
const SOURCES = ['sampled','partial','unavailable'];
const METRICS = ['memory_total_bytes','memory_used_bytes','disk_total_bytes','disk_used_bytes','uptime_seconds'];
function timestamp(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value) || !Number.isFinite(Date.parse(value))) throw new Error('Invalid snapshot timestamp');
    return value;
}
function integer(value) {
    if (!Number.isSafeInteger(value) || value < 0) throw new Error('Invalid snapshot count');
    return value;
}
function validateSnapshot(data, now = Date.now()) {
    if (!data || data.version !== 1) throw new Error('Unsupported snapshot');
    const collected_at = timestamp(data.collected_at);
    const age = now - Date.parse(collected_at);
    if (age < -120000) throw new Error('Snapshot clock is ahead');
    const metrics = {};
    for (const key of METRICS) metrics[key] = integer(data.metrics[key]);
    const cpu = data.metrics.cpu_percent;
    if (cpu !== null && (typeof cpu !== 'number' || !Number.isFinite(cpu) || cpu < 0 || cpu > 100)) throw new Error('Invalid CPU measurement');
    metrics.cpu_percent = cpu;
    if (!metrics.memory_total_bytes || !metrics.disk_total_bytes || metrics.memory_used_bytes > metrics.memory_total_bytes || metrics.disk_used_bytes > metrics.disk_total_bytes) throw new Error('Invalid resource measurements');
    const sources = {};
    for (const key of ['ssh','apache']) {
        if (!SOURCES.includes(data.sources[key])) throw new Error('Invalid log source status');
        sources[key] = data.sources[key];
    }
    const counts = {};
    for (const key of TYPES) counts[key] = integer(data.counts[key]);
    if (!Array.isArray(data.events) || data.events.length > 50) throw new Error('Invalid event list');
    const events = data.events.map(event => {
        const time = timestamp(event.time);
        if (!TYPES.includes(event.type)) throw new Error('Invalid event type');
        const eventAge = Date.parse(collected_at) - Date.parse(time);
        if (eventAge > 86400000 || eventAge < -60000) throw new Error('Invalid event age');
        const status = event.http_status;
        if (event.type === 'http_4xx' || event.type === 'http_5xx') {
            const min = event.type === 'http_4xx' ? 400 : 500;
            if (!Number.isInteger(status) || status < min || status >= min+100) throw new Error('Invalid HTTP status');
        } else if (status !== null) throw new Error('Invalid SSH event');
        return {time,type:event.type,http_status:status};
    });
    for (const key of TYPES) if (events.filter(e=>e.type===key).length > counts[key]) throw new Error('Inconsistent event counts');
    return {collected_at, age_seconds:Math.max(0,Math.floor(age/1000)), stale:age>180000, metrics,sources,counts,events};
}
async function readSnapshot(filename, now = Date.now()) {
    let handle;
    try {
        handle = await fs.open(filename,'r');
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error('Invalid snapshot file');
        const buffer = Buffer.alloc(MAX_BYTES+1);
        let offset=0;
        while(offset<buffer.length){
            const {bytesRead}=await handle.read(buffer,offset,buffer.length-offset,offset);
            if(!bytesRead) break;
            offset+=bytesRead;
        }
        if(offset>MAX_BYTES) throw new Error('Snapshot too large');
        return {status:'available',...validateSnapshot(JSON.parse(buffer.subarray(0,offset).toString('utf8')),now)};
    } catch(error) {
        return {status:error.code==='ENOENT'?'pending':'unavailable'};
    } finally {if(handle) await handle.close();}
}
function isServerOwner(db,userId,ownerEmail) {
    if(typeof ownerEmail!=='string'||!ownerEmail.trim()) return false;
    return Boolean(db.prepare('SELECT id FROM users WHERE id=? AND email=? COLLATE NOCASE').get(userId,ownerEmail.trim()));
}
module.exports={validateSnapshot,readSnapshot,isServerOwner};
