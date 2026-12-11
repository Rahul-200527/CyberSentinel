const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { resolveIPv4, isPublicIPv4, BlockedTarget } = require('./uptime');

// Conservative baseline heuristics, not a complete browser policy parser.
function analyzeHeaders(headers, secure) {
    const get = name => Object.entries(headers).filter(([key]) => key.toLowerCase() === name)
        .map(([,value]) => String(value)).join(', ').trim();
    const csp = get('content-security-policy');
    const directives = new Map();
    if (!csp.includes(',')) for (const part of csp.split(';')) {
        const [name, ...values] = part.trim().split(/\s+/);
        if (name && !directives.has(name.toLowerCase())) directives.set(name.toLowerCase(), values);
    }
    const scripts = directives.get('script-src') || directives.get('default-src') || [];
    const restricted = tokens => tokens.length > 0 && tokens.every(v => /^(?:'none'|'self'|'nonce-[A-Za-z0-9+/_=-]+'|'sha(?:256|384|512)-[A-Za-z0-9+/_=-]+')$/.test(v));
    const cspPass = restricted(scripts) && (!directives.has('script-src-elem') || restricted(directives.get('script-src-elem'))) && (!directives.has('script-src-attr') || restricted(directives.get('script-src-attr')));
    const hsts = get('strict-transport-security');
    const ages = hsts.split(';').map(x => x.trim()).filter(x => /^max-age\s*=/i.test(x));
    const age = ages.length === 1 && /^max-age\s*=\s*\d+$/i.test(ages[0]) ? Number(ages[0].split('=')[1]) : 0;
    const xfo = get('x-frame-options');
    const ancestors = directives.get('frame-ancestors');
    const framePass = ancestors ? ancestors.length === 1 && ["'none'", "'self'"].includes(ancestors[0]) : /^(deny|sameorigin)$/i.test(xfo);
    const nosniff = get('x-content-type-options');
    const referrer = get('referrer-policy');
    const ref = referrer.split(',').map(x => x.trim().toLowerCase()).pop();
    const permissions = get('permissions-policy');
    // Explicitly deny three sensitive features in this baseline.
    const pp = permissions.split(',').map(x => x.trim());
    const ppPass = ['camera','microphone','geolocation'].every(feature => {
        const matches = pp.filter(x => x.startsWith(feature + '=') || x.startsWith(feature + ' '));
        return matches.length === 1 && new RegExp('^'+feature+'\\s*=\\s*\\(\\s*\\)$').test(matches[0]);
    });
    const checks = [
        ['csp','Content-Security-Policy',25,csp,cspPass,'Configure an enforced CSP with restricted script sources; review application compatibility.'],
        ['hsts','Strict-Transport-Security',25,hsts,secure && age >= 31536000,'Use HTTPS and a max-age of at least 31536000 once HTTPS is stable.'],
        ['frame','Clickjacking protection',20,ancestors ? 'frame-ancestors '+ancestors.join(' ') : xfo,framePass,"Use CSP frame-ancestors 'none' or 'self', or X-Frame-Options DENY/SAMEORIGIN."],
        ['nosniff','X-Content-Type-Options',10,nosniff,/^nosniff$/i.test(nosniff),'Set X-Content-Type-Options: nosniff.'],
        ['referrer','Referrer-Policy',10,referrer,['no-referrer','same-origin','strict-origin','strict-origin-when-cross-origin'].includes(ref),'Set an explicit privacy-preserving Referrer-Policy.'],
        ['permissions','Permissions-Policy',10,permissions,ppPass,'Deny unused camera, microphone and geolocation features; adapt to site needs.']
    ].map(([id,name,weight,value,pass,recommendation]) => ({id,name,weight,status:pass?'pass':value?'review':'missing',value:value.slice(0,1024),recommendation:pass?null:recommendation}));
    const score = checks.reduce((sum,c)=>sum+(c.status==='pass'?c.weight:0),0);
    return {score, grade:score>=80?'good':score>=60?'moderate':score>=40?'weak':'poor', checks};
}

function readHeaders(url,address) {
    return new Promise((resolve,reject)=>{
        const request = (url.protocol==='https:'?https:http).request(url,{
            method:'HEAD', agent:false, family:4, autoSelectFamily:false,
            rejectUnauthorized:true, signal:AbortSignal.timeout(5000), maxHeaderSize:16384,
            lookup(host,options,callback) { options.all ? callback(null,[{address,family:4}]) : callback(null,address,4); },
            headers:{'User-Agent':'CyberSentinel/1.0'}
        },response=>{resolve({status:response.statusCode,headers:response.headers});response.destroy();});
        request.on('error',reject); request.end();
    });
}
function createSecurityMonitor(allowedHosts='',dependencies={}) {
    const allowed = new Set(allowedHosts.split(',').map(x=>x.trim().toLowerCase()).filter(Boolean));
    const resolve4 = dependencies.resolve4 || resolveIPv4;
    const head = dependencies.head || readHeaders;
    const unavailable = (error_code,http_status=null)=>({status:'unavailable',score:null,grade:null,checks:[],http_status,error_code});
    return async value=>{
        let url; try {url=new URL(value);} catch {throw new BlockedTarget('Invalid security monitoring URL');}
        if (!['http:','https:'].includes(url.protocol)||url.username||url.password||url.port||url.search||net.isIP(url.hostname)||!allowed.has(url.hostname)) throw new BlockedTarget('This monitoring destination is not approved');
        let addresses; try {addresses=await resolve4(url.hostname);} catch {return unavailable('DNS_FAILED');}
        if (!addresses.length||!addresses.every(isPublicIPv4)) throw new BlockedTarget('Unsafe or unsupported network destination');
        let response; try {response=await head(url,addresses[0]);} catch(error) {return unavailable(String(error.code||'REQUEST_FAILED').slice(0,80));}
        if (response.status<200||response.status>=300) return unavailable('NON_SUCCESS_HTTP_STATUS',response.status);
        return {status:'checked',...analyzeHeaders(response.headers,url.protocol==='https:'),http_status:response.status,error_code:null};
    };
}
module.exports={analyzeHeaders,createSecurityMonitor};
