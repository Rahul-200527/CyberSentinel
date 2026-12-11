(()=>{
 'use strict';
 const $=id=>document.getElementById(id);
 let busy=false, refresh=null;
 const statuses=['open','investigating','resolved'];
 function cell(row,value,cls){const td=document.createElement('td');td.textContent=value??'—';if(cls)td.className=cls;row.append(td);return td;}
 function date(value){if(!value)return '—';const d=new Date(value.replace(' ','T')+'Z');return Number.isNaN(d.getTime())?'—':d.toLocaleString('en-IN');}
 function button(parent,label,action){const b=document.createElement('button');b.type='button';b.className='ops-button';b.textContent=label;b.disabled=busy;b.addEventListener('click',action);parent.append(b);return b;}
 function empty(body,text){const row=document.createElement('tr');cell(row,text).colSpan=6;body.replaceChildren(row);}
 async function request(path,body){const options={cache:'no-store',signal:AbortSignal.timeout(10000)};if(body!==undefined){options.method='POST';options.headers={'Content-Type':'application/json','X-CS-Request':'1'};options.body=JSON.stringify(body);}const res=await fetch('/api/operations'+path,options);if(res.status===401){location.replace('/login');throw Error('Session expired');}const data=await res.json();if(!res.ok)throw Error(data.error||'Request failed');return data;}
 function render(data){
  $('active-alert-count').textContent=data.active_alerts;$('critical-incident-count').textContent=data.critical_incidents;
  const a=$('ops-alerts'),i=$('ops-incidents');a.replaceChildren();i.replaceChildren();
  for(const alert of data.alerts){const row=document.createElement('tr');cell(row,alert.severity,'ops-severity-'+alert.severity);cell(row,alert.message);cell(row,(alert.resolved_at?'Recovered':'Active')+(alert.is_read?' · Read':' · Unread'));cell(row,date(alert.created_at));cell(row,date(alert.last_seen));const actions=cell(row,'','ops-actions');if(!alert.is_read)button(actions,'Mark read',()=>mutate('/alerts/'+alert.id+'/read',{}));if(!alert.incident_id)button(actions,'Create incident',()=>mutate('/incidents',{alert_id:alert.id}));else actions.append(document.createTextNode('Incident #'+alert.incident_id));a.append(row);}
  if(!data.alerts.length)empty(a,'No alerts yet.');
  for(const incident of data.incidents){const row=document.createElement('tr');cell(row,'#'+incident.id+' · '+incident.title);cell(row,incident.severity,'ops-severity-'+incident.severity);cell(row,incident.status);cell(row,date(incident.created_at));cell(row,incident.alert_id?'#'+incident.alert_id:'—');const actions=cell(row,'','ops-actions');const select=document.createElement('select');select.setAttribute('aria-label','Status for incident '+incident.id);for(const status of statuses){const opt=document.createElement('option');opt.value=status;opt.textContent=status;select.append(opt);}select.value=incident.status;actions.append(select);button(actions,'Save',()=>mutate('/incidents/'+incident.id+'/status',{status:select.value}));i.append(row);}
  if(!data.incidents.length)empty(i,'No incidents yet.');
 }
 function load(){if(refresh)return refresh;refresh=request('').then(render).finally(()=>{refresh=null;});return refresh;}
 function message(text,ok){$('ops-message').textContent=text;$('ops-message').className=ok?'online':'offline';}
 async function mutate(path,body,reset=false){if(busy)return;busy=true;document.querySelectorAll('#alerts button,#incidents button').forEach(b=>b.disabled=true);try{if(refresh)await refresh.catch(()=>{});await request(path,body);if(reset)$('incident-form').reset();await load();message('Saved successfully.',true);}catch(e){message(e.message,false);}finally{busy=false;document.querySelectorAll('#alerts button,#incidents button').forEach(b=>b.disabled=false);}}
 $('incident-form').addEventListener('submit',e=>{e.preventDefault();mutate('/incidents',{title:$('incident-title').value.trim(),severity:$('incident-severity').value},true);});
 function poll(){if(!busy&&!document.hidden&&!$('ops-incidents').contains(document.activeElement))load().catch(e=>message('Refresh failed: '+e.message,false));}
 poll();setInterval(poll,30000);document.addEventListener('visibilitychange',poll);
})();
