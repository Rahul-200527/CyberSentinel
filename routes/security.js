const express=require('express');
const {MonitoringError}=require('../services/monitoring');
module.exports=function createSecurityRoutes(db,auth,origin,security) {
    const router=express.Router(); router.use(auth.requireAPI);
    router.get('/',(req,res)=>{
        const websites=db.prepare(`SELECT w.id AS website_id,w.name AS website_name,w.url,COALESCE(s.status,'pending') AS status,s.score,s.grade,s.checks_json,s.http_status,s.error_code,s.checked_at FROM websites w LEFT JOIN security_checks s ON s.website_id=w.id WHERE w.user_id=? ORDER BY w.id`).all(req.userId).map(({checks_json,...row})=>({...row,checks:checks_json?JSON.parse(checks_json):[]}));
        res.json({total:websites.length,websites});
    });
    router.post('/:id/check',async(req,res,next)=>{
        if(req.get('Origin')!==origin||req.get('X-CS-Request')!=='1') return res.status(403).json({error:'Invalid request origin'});
        if(!req.is('application/json')) return res.status(415).json({error:'JSON content type required'});
        const id=Number(req.params.id);
        if(!/^[1-9]\d*$/.test(req.params.id)||!Number.isSafeInteger(id)) return res.status(400).json({error:'Invalid website ID'});
        try {res.json({result:await security.runCheck(id,{userId:req.userId})});} catch(error){if(error instanceof MonitoringError)return res.status(error.statusCode).json({error:error.message});next(error);}
    });
    return router;
};
