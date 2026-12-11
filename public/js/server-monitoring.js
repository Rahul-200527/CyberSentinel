(() => {
    'use strict';
    const $ = id => document.getElementById(id);
    const labels={ssh_failed:'Failed authentication',ssh_invalid_user:'Invalid user',ssh_accepted:'Successful authentication',http_4xx:'HTTP client error',http_5xx:'HTTP server error'};
    let running=false;
    function percent(used,total){return Math.round(1000*used/total)/10;}
    function metric(id,n){$(id).textContent=n===null?'—':`${n.toFixed(1)}%`;$(id+'-bar').value=n??0;}
    function size(n,unit){return (n/(unit==='MiB'?1048576:1073741824)).toFixed(1)+' '+unit;}
    function uptime(n){return `${Math.floor(n/86400)}d ${Math.floor(n%86400/3600)}h ${Math.floor(n%3600/60)}m`;}
    function date(s){return new Date(s).toLocaleString('en-IN');}
    function empty(message){const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=4;td.textContent=message;tr.append(td);$('host-event-list').replaceChildren(tr);}
    function reset(message){
        for(const id of ['host-cpu','host-memory','host-disk'])metric(id,null);
        for(const id of ['host-uptime','host-memory-detail','host-disk-detail'])$(id).textContent='—';
        for(const key of Object.keys(labels))$('log-'+key).textContent='—';
        $('host-message').textContent=message;$('host-message').className='pending';
        $('log-source-message').textContent=message;empty(message);
    }
    function render(data){
        if(data.status!=='available')return reset(data.status==='pending'?'Waiting for the Oracle Cloud collector snapshot.':'Snapshot unavailable or invalid.');
        const m=data.metrics;
        metric('host-cpu',m.cpu_percent);metric('host-memory',percent(m.memory_used_bytes,m.memory_total_bytes));metric('host-disk',percent(m.disk_used_bytes,m.disk_total_bytes));
        $('host-memory-detail').textContent=`${size(m.memory_used_bytes,'MiB')} / ${size(m.memory_total_bytes,'MiB')}`;
        $('host-disk-detail').textContent=`${size(m.disk_used_bytes,'GiB')} / ${size(m.disk_total_bytes,'GiB')}`;
        $('host-uptime').textContent=uptime(m.uptime_seconds);
        $('host-message').textContent=(data.stale?'Stale snapshot — collector or SSH sync may be stopped. ':'Latest snapshot: ')+date(data.collected_at);
        $('host-message').className=data.stale?'offline':'online';
        for(const key of Object.keys(labels)){
            const source=key.startsWith('ssh_')?'ssh':'apache';
            $('log-'+key).textContent=data.sources[source]==='unavailable'?'—':data.counts[key];
        }
        $('log-source-message').textContent=`SSH journal: ${data.sources.ssh} · Apache logs: ${data.sources.apache}${data.stale?' · Stale snapshot':''}`;
        const rows=data.events.map(e=>{const tr=document.createElement('tr');for(const val of [date(e.time),e.type.startsWith('ssh_')?'SSH':'Apache',labels[e.type],e.http_status??'—']){const td=document.createElement('td');td.textContent=val;tr.append(td);}return tr;});
        if(rows.length)$('host-event-list').replaceChildren(...rows);else empty('No matching events in the available sample.');
    }
    async function refresh(){
        if(running)return;running=true;
        try{
            const res=await fetch('/api/server-monitoring',{cache:'no-store',signal:AbortSignal.timeout(10000)});
            if(res.status===401){location.replace('/login');return;}
            if(res.status===403){reset('Host telemetry is restricted to the configured owner.');return;}
            if(!res.ok)throw Error('Request failed');
            render(await res.json());
        }catch{reset('Unable to retrieve server telemetry.');}finally{running=false;}
    }
    refresh();setInterval(()=>{if(!document.hidden)refresh();},30000);
    document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
})();
