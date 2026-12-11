(() => {
    'use strict';
    const results=document.getElementById('security-results');
    const message=document.getElementById('security-message');
    let busy=false, refreshing=null;
    function element(tag,text,cls) {
        const el=document.createElement(tag); if(text!==undefined) el.textContent=text; if(cls) el.className=cls; return el;
    }
    function notify(text,error=false) {message.textContent=text;message.className=error?'offline':'online';}
    async function request(path,method='GET') {
        const options={method,cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(20000)};
        if(method==='POST') {options.headers={'Content-Type':'application/json','X-CS-Request':'1'};options.body='{}';}
        const response=await fetch(path,options);
        if(response.status===401){location.replace('/login');throw new Error('Session expired');}
        const data=await response.json();if(!response.ok)throw new Error(data.error||'Security request failed');return data;
    }
    function checkedAt(value) { if(!value)return 'Not checked yet'; const date=new Date(value.replace(' ','T')+'Z');return Number.isNaN(date.getTime())?'—':date.toLocaleString('en-IN'); }
    function render(websites) {
        results.replaceChildren();
        if(!websites.length) results.append(element('p','No websites registered.','security-note'));
        for(const site of websites) {
            const card=element('article',undefined,'security-site');
            const head=element('div',undefined,'security-site-head');
            const name=element('div');name.append(element('h3',site.website_name),element('p',site.url,'security-note'));
            const summary=element('div');
            const grade=['good','moderate','weak','poor'].includes(site.grade)?site.grade:'pending';
            summary.append(element('div',site.score==null?'—':`${site.score}/100`,'security-score security-'+grade),element('p',site.status==='checked'?grade.toUpperCase():site.status==='unavailable'?'Analysis unavailable':'Pending'));
            const button=element('button','Analyze Security','ssl-check-btn security-check-btn');button.type='button';button.disabled=busy;button.addEventListener('click',()=>check(site.website_id));
            head.append(name,summary,button);card.append(head,element('p','Last checked: '+checkedAt(site.checked_at),'security-note'));
            if(site.error_code)card.append(element('p',`Analysis unavailable: ${site.error_code}${site.http_status?' (HTTP '+site.http_status+')':''}`,'security-review'));
            const controls=element('div',undefined,'security-checks');
            for(const control of site.checks) {
                const status=['pass','review','missing'].includes(control.status)?control.status:'review';
                const item=element('div',undefined,'security-control');
                item.append(element('h4',control.name),element('strong',`${status.toUpperCase()} · ${status==='pass'?control.weight:0}/${control.weight}`,'security-'+status),element('code',control.value||'Header absent'));
                if(control.recommendation)item.append(element('p',control.recommendation));controls.append(item);
            }
            card.append(controls);results.append(card);
        }
    }
    function refresh(show=true) {
        if(refreshing)return refreshing;
        refreshing=request('/api/security').then(data=>{render(data.websites);if(show)notify('Security dashboard updated: '+new Date().toLocaleTimeString('en-IN'));}).catch(error=>{notify('Refresh failed; data may be outdated. '+error.message,true);throw error;}).finally(()=>{refreshing=null;});return refreshing;
    }
    function buttons(){results.querySelectorAll('.security-check-btn').forEach(b=>b.disabled=busy);}
    async function check(id){if(busy)return;busy=true;buttons();notify('Analyzing security headers...');try{if(refreshing)await refreshing;const data=await request(`/api/security/${id}/check`,'POST');await refresh(false);notify(data.result.status==='checked'?`Analysis completed: ${data.result.score}/100`:'Analysis unavailable: '+data.result.error_code,data.result.status!=='checked');}catch(error){notify(error.message,true);}finally{busy=false;buttons();}}
    refresh().catch(()=>{});setInterval(()=>{if(!busy&&!document.hidden)refresh().catch(()=>{});},30000);document.addEventListener('visibilitychange',()=>{if(!busy&&!document.hidden)refresh().catch(()=>{});});
})();
